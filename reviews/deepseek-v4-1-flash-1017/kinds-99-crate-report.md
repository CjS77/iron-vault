# `iron-vault-kinds` — crate report

- Crate: `iron-vault-kinds`
- Review units: K1 (static/basic resolution and secret types), K2 (OAuth login, token and account proof)
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`crate synthesizer`)
- Module reports: [K1](kinds-01-resolution-secret-types.md), [K2](kinds-02-oauth.md)

## 1. Crate role and bounded-context boundary

`iron-vault-kinds` is the credential-transformation bounded context of the workspace. It receives decrypted
`CredentialMaterial` from the store, validates it against its kind's field rules, and produces the value a route's slot
receives together with the `ScrubPatterns` the response scrubber must apply: `Resolution` carries both, so the value can be
dropped and wiped after the final outgoing-request check. It also owns the OAuth wire formats on the service side of the
boundary — PKCE verifier and login state, consent URL, pasted-address parsing, token-response parsing, and the
`id_token`/userinfo account proof — because those are pure encodings of provider conversations, not the conversations
themselves.

The boundary is respected in both directions. The crate's only workspace dependency is `iron-vault-policy`, and it uses
only that crate's published vocabulary (`Slot`, `SlotValue`, `ProviderDefinition`, `Redirect`); it never reaches into
policy, store or binary internals. Every value object has private fields and a fallible constructor; there is no file,
network or clock access and no serde-serialized secret type in the reviewed transformation paths. The one qualification
is `RecordId::new_random` ([record_id.rs:45](../../crates/iron-vault-kinds/src/record_id.rs#L45)), which draws from the
OS random source through uuid and panics if it fails (K1-03); the crate is otherwise pure. HTTP, secrets storage,
refresh scheduling and login orchestration all stay in `iron-vault`.

## 2. Module scores

| Unit | Report | DDD | Fit | Parsimony | DRY | Perf/Sec | Docs | Design | Overall |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| K1 Static/basic resolution and secret types | [kinds-01](kinds-01-resolution-secret-types.md) | 5 | 4 | 4 | 4 | 4 | 4 | 5 | 4.3 |
| K2 OAuth login, token and account proof | [kinds-02](kinds-02-oauth.md) | 5 | 4 | 5 | 4 | 5 | 4 | 4 | 4.4 |

Module overalls are the means of each report's seven axes, as published there: K1 `30/7 = 4.29`, K2 `31/7 = 4.43`.

## 3. Crate aggregate

Per-axis means across the two units:

| Axis | K1 | K2 | Sum | Mean |
|---|---:|---:|---:|---:|
| DDD architecture | 5 | 5 | 10 | **5.00** |
| Fit for purpose | 4 | 4 | 8 | **4.00** |
| Parsimony | 4 | 5 | 9 | **4.50** |
| DRY | 4 | 4 | 8 | **4.00** |
| Performance/security | 4 | 5 | 9 | **4.50** |
| Documentation | 4 | 4 | 8 | **4.00** |
| Design intent | 5 | 4 | 9 | **4.50** |

Mean overall, computed both ways and agreeing:

```text
mean of axis means  = (5.00 + 4.00 + 4.50 + 4.00 + 4.50 + 4.00 + 4.50) / 7
                    = 30.50 / 7 = 4.357  -> 4.36
mean of module sums = (30/7 + 31/7) / 2
                    = (61/7) / 2 = 61/14 = 4.357  -> 4.36
```

**Crate overall: 4.36/5 (4.4 to one decimal).** DDD is a uniform 5.00; Parsimony, Performance/security and Design
intent sit at 4.50, while Fit, DRY and Documentation are the drags at 4.00. No axis falls below 4.

## 4. Cross-module findings

Each finding ends with the action taken in epic EP-51. A commit is the last commit of that ticket on `main`, and the ticket's other commits come just before it.

The module reports contain the evidence and fixes; the list below ranks only what spans units or the crate's
consumers, and removes the overlap between them. Severity is the module report's.

1. **High/confirmed — Owner-entered static or Basic secrets have no size bound, while OAuth fields do (K1-01).**
   `CredentialMaterial::validate` and `basic_kind::validate` check content only
   ([material.rs:50](../../crates/iron-vault-kinds/src/material.rs#L50), [basic_kind.rs:78](../../crates/iron-vault-kinds/src/basic_kind.rs#L78)),
   yet the admin owner-input frame permits 64 KiB ([protocol.rs:84](../../crates/iron-vault/src/admin/protocol.rs#L84)).
   The store seals and writes the record without comparing it to `MAX_RECORD_FILE_LEN`
   ([write.rs:464](../../crates/iron-vault-store/src/vault/write.rs#L464), [load.rs:22](../../crates/iron-vault-store/src/vault/load.rs#L22)),
   and the next open refuses the oversized file as damaged
   ([store_fs.rs:126](../../crates/iron-vault-store/src/store_fs.rs#L126)): durable loss of that record's material and a
   route outage. The asymmetry is the point: K2 bounds every provider-derived field (8 KiB secrets, 512-byte text,
   16 KiB response — [oauth_field.rs:88](../../crates/iron-vault-kinds/src/oauth_field.rs#L88),
   [oauth_token_response.rs:99](../../crates/iron-vault-kinds/src/oauth_token_response.rs#L99)), so only the
   owner-supplied static/basic path can create an unreadable record. Fix at the writer (preferred) or with a documented
   field bound; guide: [K1 remediation](kinds-01-resolution-secret-types-remediation.md#k1-01--an-owner-entered-static-or-basic-secret-can-produce-an-unreadable-record).

   **Action:** Fixed (K-481 `c8d642cc`).
2. **Low/confirmed — A provider error body with a wrongly typed sibling field is classified `Malformed`, not `Refused`
   (K2-01).** `TokenResponse::parse` type-checks the whole body before it reads `error`
   ([oauth_token_response.rs:106](../../crates/iron-vault-kinds/src/oauth_token_response.rs#L106)), so
   `{"error":"invalid_grant","access_token":5}` never reaches `Refused`. `RefreshFailure::of_response` then maps it to
   `Unparseable` ([refresh.rs:105](../../crates/iron-vault/src/token_slots/refresh.rs#L105)); for `rotation = "never"` a
   refused refresh token is retried instead of reaching needs-login. The consequence lives in the token-slot consumer,
   which is why it spans units; guide:
   [K2 remediation](kinds-02-oauth-remediation.md#k2-01--a-provider-error-body-with-a-wrongly-typed-field-is-malformed-not-refused).

   **Action:** Fixed (K-507 `f326b88a`).
3. **Low/confirmed — The OAuth text-field rule is duplicated in the admin list decoder (K2-02).**
   `oauth_field::check` is `pub(crate)` ([oauth_field.rs:88](../../crates/iron-vault-kinds/src/oauth_field.rs#L88)), so
   `take_text` reimplements the non-empty, length and control-character checks
   ([admin/protocol/list/oauth.rs:86](../../crates/iron-vault/src/admin/protocol/list/oauth.rs#L86)); only the length
   constant is shared. The rule is the same at both boundaries, so a tightening in one place and not the other becomes a
   frame rejection or a status/list divergence. Guide:
   [K2 remediation](kinds-02-oauth-remediation.md#k2-02--the-oauth-text-field-rule-is-duplicated-in-the-admin-list-decoder).

   **Action:** Won't Fix.
4. **Preservation — Record-token binding and scrub complementarity must not regress (K1/K2 boundary).**
   `AccessToken` carries the record ID and `resolve` refuses a foreign token
   ([oauth_kind.rs:27](../../crates/iron-vault-kinds/src/oauth_kind.rs#L27),
   [oauth_kind.rs:77](../../crates/iron-vault-kinds/src/oauth_kind.rs#L77)); account records fill header slots only.
   On the K1 side, `Resolution` owns the value and patterns together
   ([resolve.rs:446](../../crates/iron-vault-kinds/src/resolve.rs#L446)), and the scrub set covers static and Basic
   forms; on the K2 side it covers the access token in every static encoding plus the refresh token and client secret
   ([oauth_kind.rs:89](../../crates/iron-vault-kinds/src/oauth_kind.rs#L89)). This is the invariant the crate exists to
   keep, and the module reports' preservation lists are the regression contract.

Two lower-grade themes recur in both units and are not new findings:

- **Documentation overstates guarantees (K1-05, K2-03).** Both units score 4/5: a record "that could never fill a slot"
  still validates ([material.rs:47](../../crates/iron-vault-kinds/src/material.rs#L47)), and `read_userinfo` says "a
  number" where only an unsigned JSON integer is accepted
  ([oauth_account_proof.rs:158](../../crates/iron-vault-kinds/src/oauth_account_proof.rs#L158)).

  **Action:** Fixed (K-504 `9637d4f6`).
- **Boundary tests pin one side only (K1-06, K2-04).** K1 tests the URL-safe base64 `+` mapping but not `/`
  ([scrub.rs:140](../../crates/iron-vault-kinds/src/scrub.rs#L140)); K2 tests over-`MAX_RESPONSE_LEN` but not acceptance
  at exactly the limit ([oauth_token_response/tests.rs:142](../../crates/iron-vault-kinds/src/oauth_token_response/tests.rs#L142)).
  An off-by-one in either limit or an alphabet regression would pass.

  **Action:** Won't Fix.

The other duplicated bound — `MAX_RESPONSE_LEN` copied in the service's provider buffer — is deliberate defence in
depth and is not counted as a DRY defect. No module-level finding was merged away: K1-03 (`RecordId::new_random`), K1-02
(non-ASCII header key) and K1-04 (`SecretField::Display`) are single-unit items with their own guides.

## 5. Assessment

`iron-vault-kinds` is the workspace's pure credential-transformation context: it turns decrypted material into a slot
value and the scrub patterns that must follow it, and it parses the OAuth wire formats that path depends on. Both units
do this without touching storage or the clock, and with one vocabulary: `CredentialMaterial` is a closed enum, every
OAuth value object has private fields and a fallible constructor, and `Resolution` keeps the value and the patterns
together so the value dies after the final check. The tests are strong at the boundaries that matter most — kind/slot
parity, PKCE vectors, paste strictness, scrubbed encodings, redacted `Debug` — and both units are clean under clippy,
fmt and doc.

The weaknesses are narrow but sit where the crate meets its consumers. Its content rules have no length ceiling for
static and Basic secrets while OAuth fields have several; the store accepts what the crate validated and can persist a
record larger than `MAX_RECORD_FILE_LEN` that the next open declares damaged. That is the crate's only high-severity
finding and its highest-value remediation: reject an oversized sealed record at write time, or give static/basic fields
a documented bound. What remains is boundary classification and duplication — an error body parsed too strictly to be
recognised as a provider refusal, and the OAuth text rule copied into the admin decoder — plus documentation promising
slightly more than the code enforces. Fixing the size bound, then the two boundary items, would let the implementation
match the crate's otherwise high standard. A reader should trust the pure model and the secret-type discipline, and
treat the write-side size gap as the one defect that can lose a user's credential.

## 6. Project context

This crate report is folded into the [project report](01-project-report.md). Remediation steps, acceptance checks and
preservation lists are in the module guides:
[K1 remediation](kinds-01-resolution-secret-types-remediation.md),
[K2 remediation](kinds-02-oauth-remediation.md).
