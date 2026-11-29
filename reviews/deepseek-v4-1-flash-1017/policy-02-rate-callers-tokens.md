# P2 — Rate limits, caller identity and tokens

- Crate: `iron-vault-policy`
- Review unit: `rate_limit.rs`, `rate_limiter.rs`, `token_bucket.rs`, `caller_identity.rs` and tests, `caller_token.rs` and tests, `token_hash.rs`, and the rate/caller policy examples
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`policy-reviewer`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 5/5 | The unit is pure policy: value objects (`RateLimit`, `CallerToken`, `TokenHash`), a shared limiter aggregate and domain services (`identify_caller`, `charge`), with no I/O and no leak of storage or wire models. |
| Fit for purpose | 5/5 | Token generation, canonical parsing, constant-time hash matching, listener/peer-uid/token identification and the both-or-neither bucket charge all do their specified jobs, with boundary tests for malformed headers, duplicates, races, clocks and overflow. |
| Parsimony | 4/5 | The logic is lean, but `TokenBucket` stays exported with `try_take`, `level_at` and `as_duration` public even though only tests call them; production enforcement uses `refill_and_check`/`spend`. |
| DRY | 5/5 | Bucket arithmetic, header-sole-value handling, canonical encoding checks and error mapping each have one implementation; validation of caller limits and token-hash uniqueness lives in one place. |
| Performance/security | 5/5 | Digests compare with `subtle::ConstantTimeEq`, every token candidate is consumed with no early return, token bytes come from a `CryptoRngCore` and are zeroized, bucket arithmetic saturates, and no secret reaches `Debug`, errors or responses. |
| Documentation | 4/5 | Module and item docs are unusually thorough, but the `TokenBucket` helper docs claim production consumers that do not exist, and the reference's bucket-start wording does not match when the limiter is actually created. |
| Design intent | 4/5 | The limiter itself follows spec §7/§8, but starting its clock at the config-check instant rather than when Ready begins lets a slow check/rebuild hand a high-rate route already-refilled tokens, weakening the stated "no fresh burst" rule. |

**Module overall:** 4.6/5 (mean of the seven axes).

## Assessment

Unit P2 covers the pure policy machinery behind caller authentication and rate limiting: 256-bit `ivt_` tokens and their BLAKE2b-256 hashes, listener + peer-uid/token identification, and per-route/per-caller token buckets. The design is disciplined: tokens are secret-bearing types with redacted `Debug`, no `Clone`/`Display`/serde, and a canonical base64url format; `TokenHash::of` covers the full text and `matches` compares digests in constant time; `sole_match` consumes every candidate; peer listeners cannot fall through to token logic; a charge checks both buckets before spending either; bucket arithmetic is exact, saturating and tested against extreme values, backwards clocks and races. Tests are strong and boundary-focused, including known-answer vectors, non-canonical endings, repeated headers, poisoned locks and a 64-thread race.

The weaknesses are documentation, API surface and one integration timing edge, not the core security logic. `TokenBucket::try_take`/`level_at` are public and documented as enforcement/status consumers, but production enforcement uses `refill_and_check`/`spend`, and no status field reports bucket levels. Separately, the limiter is built with the config-check instant rather than the Ready instant, so the reference's promise that a reload never hands out a fresh burst is not guaranteed for a slow check/rebuild of a high-rate route. A reader should trust the token and bucket logic, and tighten the docs and limiter start time before relying on the stated restart behaviour.

## Key findings

- **Medium/confirmed (cross-cutting) — Rate-limit buckets start at the config-check instant, not when Ready begins.** [`RateLimiter::new`](../../crates/iron-vault-policy/src/rate_limiter.rs#L108) starts every bucket at the `now` it is given, and [`config_check::run`](../../crates/iron-vault/src/config_check.rs#L454) passes `Instant::now()` before the listener rebuild and snapshot publish in [`enter_ready`](../../crates/iron-vault/src/service_context.rs#L1070); the reference promises buckets start empty when the service becomes Ready and "neither a restart nor a reload ever hands out a fresh burst" ([configuration.md](../../book/src/reference/configuration.md#L518)). A slow check/rebuild lets a high-rate route begin serving with tokens already accrued, up to a full burst.
- **Low/confirmed — `TokenBucket`'s public helpers are test-only, but their docs claim production consumers.** [`level_at`](../../crates/iron-vault-policy/src/token_bucket.rs#L88) says it is "Intended for tests and the `status` report; enforcement goes through `TokenBucket::try_take`", yet enforcement calls `refill_and_check` and `spend` ([rate_limiter.rs](../../crates/iron-vault-policy/src/rate_limiter.rs#L161)), the status report has no rate field ([status.rs](../../crates/iron-vault/src/admin/protocol/status.rs#L38)), and `try_take`, `level_at` and `as_duration` are called only from tests.

## Remediation

[Detailed remediation guide](policy-02-rate-callers-tokens-remediation.md)
