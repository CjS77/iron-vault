# Project-wide remediation guide

- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Scope: cross-crate architecture, shared vocabulary, duplicate logic and project-level documentation, feature and release claims
- This guide is project-wide. Module-local evidence and narrower fixes stay in the module remediation guides and are linked under **Cross-references**. No source, test, design or Kanban file was changed by the review.

Stable IDs run from P-01 to P-17. P-01 to P-05 retain the prior review's numbering so the same global findings keep the same names; P-06 onward are the cross-crate findings found or re-scoped in this review.

## Findings

### P-01 — Resolve the Apache-2.0 / MPL-2.0 conflict in the implementation specification

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Documentation / design intent
- **Evidence:** [Cargo.toml](../../Cargo.toml#L10), [CHANGELOG.md](../../CHANGELOG.md#L163), [LICENSE](../../LICENSE#L1), [implementation-specification.md](../../design/implementation-specification.md#L63), [implementation-specification.md](../../design/implementation-specification.md#L93)
- **What happens:** the workspace package and root licence are MPL-2.0, and the changelog records the move from Apache-2.0. The implementation specification's Q-7 decision row and §4 still instruct implementers to release under Apache-2.0.
- **Why it matters:** an implementer following the design receives a licence instruction that contradicts the code's SPDX headers, the package metadata and the root LICENSE. This is a governance/documentation conflict, not a legal opinion.
- **Smallest fix:** update Q-7 and §4 to MPL-2.0 if that is the owner's intent; if the intent is uncertain, stop and ask rather than relicensing. Then search maintained design, README, book, package and site text for the old claim. Do not mechanically relicense source files to satisfy stale prose.
- **Acceptance check:** `rg 'Apache-2.0' design README.md book packaging site` finds no maintained instruction outside historical changelog text; `Cargo.toml`, `LICENSE`, package metadata and the SPDX workflow agree.

### P-02 — Reconcile README and book TPM release-status claims with the dated design evidence

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [README.md](../../README.md#L65-L69), [README.md](../../README.md#L76-L80), [tpm-unlock.md](../../book/src/cookbook/tpm-unlock.md#L10), [tpm-approval.md](../../book/src/cookbook/tpm-approval.md#L4), [tpm-unlock.md](../../design/tpm-unlock.md#L660-L664), [tpm-approval-signer.md](../../design/tpm-approval-signer.md#L588-L595)
- **What happens:** README says TPM unlock and the TPM approval signer have had no real-machine release check; the two recipes repeat the claim. The TPM unlock design says its gate was met on 2026-11-27, including a firmware-TPM hardware run, and the signer design says its release check completed on 2026-11-26 with both emulated and hardware runs.
- **Why it matters:** a reader following the README or either recipe is given a status that the design's dated evidence contradicts. The book and design cannot both be current, and the reader cannot tell which qualifications still apply.
- **Smallest fix:** update the README status sentences and both recipes to state the dated gate results, the supported OS, emulated versus firmware TPM, skipped items and the remaining package/Compose/provider gates; link the evidence records. Keep the whole-package release-check caveat.
- **Acceptance check:** README and both TPM recipes state the same current scope and link the same evidence; no stale "no release check" sentence remains for those TPM components; the unrelated K-372 package-install gap is still named as a gap.

### P-03 — Complete and correct the implementation-spec architecture inventory

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation / DDD
- **Evidence:** [implementation-specification.md](../../design/implementation-specification.md#L7-L12), [glossary.md](../../design/glossary.md#L15-L22), [iron-vault-tpm-protocol/Cargo.toml](../../crates/iron-vault-tpm-protocol/Cargo.toml#L9-L13), [iron-vault-tpm-signer/Cargo.toml](../../crates/iron-vault-tpm-signer/Cargo.toml#L19-L33), [tpm-approval-signer.md](../../design/tpm-approval-signer.md#L621-L622)
- **What happens:** the implementation structure table lists four crates. The workspace and the glossary have six: `iron-vault-tpm-protocol` and `iron-vault-tpm-signer` are missing. The table also describes `iron-vault-kinds` as owning "constrained token-endpoint adapters", although kinds performs no I/O and the binary owns transport.
- **Why it matters:** a reader cannot derive the shared-kernel/process boundary or the "only the signer links tss-esapi" rule from the implementation specification. The misdescription of kinds also obscures the pure-context rule.
- **Smallest fix:** add the protocol and signer rows, describe the protocol as a pure shared kernel and the signer as the only crate that links `tss-esapi`, and correct kinds to credential transformation and OAuth wire formats with no I/O. Link `design/tpm-approval-signer.md`.
- **Acceptance check:** the table's rows match `crates/*/Cargo.toml` and the glossary's six rows; no pure crate is described as an adapter or I/O owner; the dependency direction remains acyclic.

### P-04 — Preserve the dependency boundaries and record the duplicate generations

- **Severity:** low (preservation)
- **Confidence:** confirmed
- **Axis:** Parsimony / supply chain
- **Evidence:** [Cargo.lock](../../Cargo.lock#L940-L960), [Cargo.lock](../../Cargo.lock#L2062-L2106), [Cargo.lock](../../Cargo.lock#L200-L209), [Cargo.toml](../../Cargo.toml#L42-L55), [Cargo.toml](../../Cargo.toml#L77-L79), [Cargo.toml](../../Cargo.toml#L124-L127)
- **What happens:** `cargo tree -d --offline` still reports two generations each of `rand`, `rand_core` and `getrandom`, plus two `base64` versions. The forcing dependencies are: `rand 0.8.8` ← `age 0.12.1`/`age-core 0.12.0`; `rand 0.10.3` ← dev-only `proptest 1.12.0`; `rand_core 0.6.4` ← the direct workspace dependency plus `crypto-bigint`/`elliptic-curve` and `p256`/age; `rand_core 0.10.1` ← `chacha20`/proptest (dev only); `getrandom 0.2.17` ← `rand_core 0.6.4` and `ring 0.17.14`; `getrandom 0.4.3` ← store, `uuid 1.29.0`, `tss-esapi 7.7.0` with `tpm`, and proptest's rand. `base64 0.22.1` comes through age/age-core/reqwest; `0.23.1` through hyper-util/pem/kinds/policy.
- **Why it matters:** two copies of each random-source crate and two base64 copies add audit and upgrade work. The review found no weak random source and no third generation; the risk is a future production dependency pulling another generation or forcing incompatible traits together.
- **Smallest fix:** no code change now. Record the forcing crate in each upgrade ticket or as a manifest comment; before adding or bumping, run `cargo tree -d --offline`. Do not force incompatible `rand`/`rand_core` traits or downgrade `base64` across incompatible APIs. Unify only when an upstream permits it.
- **Acceptance check:** `cargo tree -d --offline` shows no third `rand`/`rand_core`/`getrandom` generation; every remaining duplicate names its forcing dependency in the ticket or manifest; no production crate depends on the proptest-only generation.

### P-05 — Close the release-evidence gaps without conflating them with code defects

- **Severity:** low (preservation)
- **Confidence:** confirmed
- **Axis:** Fit for purpose / release evidence
- **Evidence:** [v0-acceptance.md](../../design/v0-acceptance.md#L41), [v0-acceptance.md](../../design/v0-acceptance.md#L80), [v0-acceptance.md](../../design/v0-acceptance.md#L264), [v0-acceptance.md](../../design/v0-acceptance.md#L274), [v0-acceptance.md](../../design/v0-acceptance.md#L289)
- **What happens:** the v0 acceptance index still marks real FX/Brave/Venice runs (K-373), a recorded install-check run (K-372) and a real-target streaming figure (K-373) as gaps. These are release evidence gaps, not newly discovered implementation defects.
- **Why it matters:** unit tests and internal mock upstreams do not prove provider behaviour, a protected install on the target OS, or streaming performance against a real API.
- **Smallest fix:** run the already specified owner-controlled checks with disposable credentials and the intended protected deployment. Record revision, platform, exact cases, failures and skipped items in evidence documents; update the indexes only for what was demonstrated.
- **Acceptance check:** every executed check has an evidence record and its index row no longer says "gap"; checks not executed remain gaps, and no unsupported platform/provider/performance claim is added.

### P-06 — Bound a record against the reader's limit before writing it

- **Severity:** high
- **Confidence:** confirmed
- **Axis:** Fit for purpose / durable data
- **Evidence:** [material.rs](../../crates/iron-vault-kinds/src/material.rs#L50-L58), [basic_kind.rs](../../crates/iron-vault-kinds/src/basic_kind.rs#L78-L88), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L83-L84), [write.rs](../../crates/iron-vault-store/src/vault/write.rs#L456-L460), [load.rs](../../crates/iron-vault-store/src/vault/load.rs#L18-L26), [load.rs](../../crates/iron-vault-store/src/vault/load.rs#L101-L105), [store_fs.rs](../../crates/iron-vault-store/src/store_fs.rs#L124-L130)
- **What happens:** `CredentialMaterial::validate` and `basic_kind::validate` enforce non-empty and content rules but no length ceiling. The admin owner-input frame permits up to 64 KiB. `seal_record` encodes and seals the record and durably writes it without comparing the encoded or sealed length with `MAX_RECORD_FILE_LEN`. The next open reads the record under that 64 KiB bound and classifies an oversized file as unreadable/damaged.
- **Why it matters:** an owner can add a static key or Basic pair large enough that the sealed record exceeds the reader's limit. The write succeeds, the next open loses that credential, and every route using it becomes unavailable. This is durable loss of the record's material, not a transient validation error.
- **Smallest fix:** check the encoded or sealed length against `MAX_RECORD_FILE_LEN` in `seal_record` or the record write path before the durable replace, and return a typed, secret-free too-large error. The writer check is preferred over a kinds-only bound because it protects every caller and future kind. Do not truncate or silently skip the record.
- **Acceptance check:** adding or replacing with a near-64 KiB static key or Basic pair fails with a typed error and leaves the vault unchanged; a record at the limit reopens healthy; one byte over is refused before the durable replace; the error contains no secret bytes.

### P-07 — Make publishing conditional on the service context still being live

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** DDD / lifecycle security
- **Evidence:** [known_issues.md](../../design/known_issues.md#L5-L18), [service_context.rs](../../crates/iron-vault/src/service_context.rs#L325-L331), [service_context.rs](../../crates/iron-vault/src/service_context.rs#L1079-L1081), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L364-L368)
- **What happens:** a detached config check or approval owns its own `Arc`s and can reach `enter_ready` after the last `Arc<ServiceContext>` has dropped. `enter_ready` unconditionally calls `serve_writing_through`, which installs a new `VaultWriter` and the vault identity it holds. `Drop for ServiceContext` has already refused the holder, so this reinstalls them.
- **Why it matters:** the vault identity outlives the service, contrary to the secret-handling rule. The production window is narrow because dropping the last context normally means process exit, but a test or future embedding can hit it. The same cancellation family appears in approval and vault-change completion paths noted by A8/A9.
- **Smallest fix:** have `enter_ready` (and the approval settle path) publish only while a liveness/ownership guard proves the context is still alive; otherwise settle the state without installing a snapshot or writer. Alternatively make the holder refuse a write after `Drop`'s refusal. Keep the property that a check for a live context always settles and never strands `Checking`.
- **Acceptance check:** drop the last context while a check is in flight; the task completes without a writer or identity in the holder; a live context's check still settles; lock-drain and `IdentityHeld` reporting tests stay meaningful.

### P-08 — Reject duplicate listener endpoints in policy

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** DDD / design intent
- **Evidence:** [validated.rs](../../crates/iron-vault-policy/src/validated.rs#L186-L195), [listener.rs](../../crates/iron-vault-policy/src/listener.rs#L45-L62), [socket_file.rs](../../crates/iron-vault/src/socket_file.rs#L200-L214), [request_listeners.rs](../../crates/iron-vault/src/request_listeners.rs#L222-L237), [glossary.md](../../design/glossary.md#L337)
- **What happens:** `ValidatedConfig` has no check comparing listener endpoints. Two listeners with the same Unix path are both accepted and opened; the second bind's `remove_stale` unlinks the first listener's live service-owned socket. Callers then reach whichever listener was opened last, while the first is unreachable. Two TCP listeners on the same address fail the second bind and are left out and reported as a listener failure.
- **Why it matters:** an approved config can promise two listeners that cannot both serve, and a runtime map order decides which one callers get. The glossary says listeners cannot conflict, so validation and the runtime contract disagree.
- **Smallest fix:** add one policy check over the listener map that compares `Endpoint` values and returns a `ValidationError` naming both listeners. Do not encode precedence by map order. The runtime-side rebuild/socket behavior belongs to A10/P1.
- **Acceptance check:** `config check` and approval reject duplicate Unix paths and duplicate TCP addresses, naming both listeners; no live socket is unlinked at activation; unique endpoints still open unchanged.

### P-09 — Start rate-limit time when the service becomes Ready

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Fit for purpose / design intent
- **Evidence:** [rate_limiter.rs](../../crates/iron-vault-policy/src/rate_limiter.rs#L102-L108), [config_check.rs](../../crates/iron-vault/src/config_check.rs#L448-L455), [service_context.rs](../../crates/iron-vault/src/service_context.rs#L1045-L1081), [configuration.md](../../book/src/reference/configuration.md#L518-L522)
- **What happens:** `RateLimiter::new` records `Instant::now()` while the config check is still building clients and the snapshot. The listener rebuild and publish happen later in `enter_ready`, so the buckets refill during the interval before Ready. The reference says every bucket starts empty each time the service becomes Ready.
- **Why it matters:** a slow check or listener rebuild grants early requests tokens they should not have. The burst is still bounded, so this is not an authorization bypass, but the documented rate-limit guarantee is false.
- **Smallest fix:** construct or rebase the limiter at the Ready transition, or pass the Ready instant from `enter_ready` into the snapshot's limiter. Keep policy pure by having the binary supply the instant.
- **Acceptance check:** with a delayed check/listener rebuild, the first request immediately after Ready sees an empty bucket and the documented retry; a test asserts `level_at(ready_instant)` is zero; a reload still cannot hand out a fresh burst.

### P-10 — Guard the TPM test harnesses before any destructive command

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Performance/security (test safety)
- **Evidence:** [swtpm.rs](../../crates/iron-vault-tpm-signer/tests/swtpm.rs#L47-L75), [tpm_approver_linux.rs](../../crates/iron-vault/tests/tpm_approver_linux.rs#L56-L58), [tpm_approver_linux.rs](../../crates/iron-vault/tests/tpm_approver_linux.rs#L644-L650), [approver_add_tpm.rs](../../crates/iron-vault/tests/signers/approver_add_tpm.rs#L383-L388), [tpm-signer-check.sh](../../scripts/release/tpm-signer-check.sh#L546-L550)
- **What happens:** both test harnesses trust `IRON_VAULT_SWTPM` and call `set_da`/`tpm2_dictionarylockout`, `tpm2_clear` and `tpm2_changeauth` without checking the target's manufacturer. The release script already refuses a non-IBM emulator before its destructive items.
- **Why it matters:** a mis-set variable, a copied command or a future default can clear or change a real TPM's authorization/lockout state. The tests are ignored, but the documented command and the shared harness make an accident plausible.
- **Smallest fix:** extract one shared guard that reads `TPM2_PT_MANUFACTURER`, requires the emulator's IBM value, and runs before any destructive `tpm2-*` command in both crates. Keep the swtpm CI path unchanged.
- **Acceptance check:** a harness invoked with a non-emulator TCTI exits before any `tpm2_dictionarylockout`, `tpm2_clear` or `tpm2_changeauth`; the swtpm CI job still runs the same tests; the release script and test guard agree.

### P-11 — Move the signable-message table into `iron-vault-tpm-protocol`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY / signing-boundary design
- **Evidence:** [encoding.rs](../../crates/iron-vault-store/src/approval/encoding.rs#L20-L27), [proof_payload.rs](../../crates/iron-vault-store/src/approval/proof_payload.rs#L24-L31), [message.rs](../../crates/iron-vault-tpm-signer/src/message.rs#L8-L21), [lib.rs](../../crates/iron-vault-tpm-protocol/src/lib.rs#L32-L43), [tpm-approval-signer.md](../../design/tpm-approval-signer.md#L197-L199)
- **What happens:** the store defines `IVAP`, `IVPP` and `IVMA` and their lengths; the signer independently re-declares all three `(magic, version, length)` triples in `SIGNABLE`. The shared protocol crate exports key, signature and approver lengths but not the signable messages.
- **Why it matters:** the copies must change together. A narrower signer is fail-closed, but a widened entry enlarges the TPM signing oracle the design deliberately limits. The protocol crate is the only crate both binaries can share because the signer must not depend on the store.
- **Smallest fix:** add the three triples, or a `MessageKind` classifier, to `iron-vault-tpm-protocol`; have the store build payloads from the shared constants and the signer classify with the shared table. Keep the exact-length and exact-version checks.
- **Acceptance check:** `rg 'b"IVAP"|b"IVPP"|b"IVMA"'` finds the definitions only in the protocol crate (tests and design examples excepted); the signer still refuses wrong magic, version and length; store payload lengths still match the shared table.

### P-12 — Complete the secret-type inventory and compile-time guards

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Security hygiene / documentation
- **Evidence:** [secret-handling.md](../../design/secret-handling.md#L12-L19), [pin.rs](../../crates/iron-vault-tpm-protocol/src/pin.rs#L100-L101), [export_identity.rs](../../crates/iron-vault-store/src/export_identity.rs#L40-L40), [import.rs](../../crates/iron-vault-store/src/import.rs#L45-L55), [import_check.rs](../../crates/iron-vault-store/src/import_check.rs#L123-L128), [import_check.rs](../../crates/iron-vault-store/src/import_check.rs#L231-L236), [secret_types_tests.rs](../../crates/iron-vault-store/src/secret_types_tests.rs#L20-L36), [init/tests.rs](../../crates/iron-vault-store/src/init/tests.rs#L289-L313), [lib.rs](../../crates/iron-vault-tpm-protocol/src/lib.rs#L23-L30), [lib.rs](../../crates/iron-vault-tpm-signer/src/lib.rs#L9-L11)
- **What happens:** the inventory rule says every secret-bearing type is listed and has no `Clone`, and that each crate's `secret_types_tests` enforces it. `TpmApprovalPin` and `TpmAuthValue` are absent; `TpmAuthValue` derives `Clone`. `ExportPassphrase` has an assertion but no inventory row; `ImportKeys`, `OpenedBundle` and `VerifiedBundle` have neither. Neither TPM crate has a `secret_types_tests` module.
- **Why it matters:** a future `Debug`, `Clone` or serde regression in these types would not fail a compile-time guard. `TpmAuthValue` already violates the stated no-`Clone` rule; each clone is `Zeroizing`, so this is an undocumented exception, not a live disclosure.
- **Smallest fix:** add the missing inventory rows; add `secret_types_tests` to both TPM crates; either remove `TpmAuthValue`'s `Clone` or document and assert a reviewed exception; include the vault identity in the init leak scan.
- **Acceptance check:** every secret-bearing type in the workspace has an inventory row and a trait/`Debug` assertion; `TpmAuthValue` is non-`Clone` or the exception is documented; a grep for each type finds the inventory entry; the TPM crates fail to compile if a listed type gains `Clone`, `Display` or serde.

### P-13 — Share the OAuth text-field rule between kinds and the admin decoder

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [oauth_field.rs](../../crates/iron-vault-kinds/src/oauth_field.rs#L87-L108), [oauth.rs](../../crates/iron-vault/src/admin/protocol/list/oauth.rs#L84-L92)
- **What happens:** `oauth_field::check` is `pub(crate)`, and the admin list decoder reimplements the same non-empty, `MAX_TEXT_LEN` and no-control-character rule in `take_text`. Only the length constant is shared.
- **Why it matters:** a tightening in one place and not the other becomes a frame rejection or a `status`/`list` divergence. The two boundaries should enforce exactly the same rule.
- **Smallest fix:** expose a checked-text helper from kinds (for example `OAuthField::check_text`) and call it from the admin decoder; keep the shared constants.
- **Acceptance check:** one implementation of the text-field rule; boundary tests at exactly `MAX_TEXT_LEN`, one byte over, empty and with a control character pass through both the kinds constructor and the admin decoder identically.

### P-14 — Make the admission-pause proof unforgeable or explicitly conventional

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DDD / boundary enforcement
- **Evidence:** [transaction.rs](../../crates/iron-vault-store/src/approval/transaction.rs#L52-L59), [transaction.rs](../../crates/iron-vault-store/src/approval/transaction.rs#L318-L322), [serving_snapshot.rs](../../crates/iron-vault/src/serving_snapshot.rs#L551-L553)
- **What happens:** `AdmissionPaused` is an empty public trait and `commit` takes it by reference without reading it. Any type can implement it. The service's `AdmissionPause` is the one production implementation, and the store's own tests can use a dummy.
- **Why it matters:** the store's "a commit cannot run unless admission is paused" is a convention, not a type guarantee. A future caller can commit while requests are still admitted without a compile error.
- **Smallest fix:** make the proof unforgeable across the crate boundary (for example, a store-owned commit callback that runs only after the caller pauses, or a sealed proof minted through a store API the binary implements). At minimum, rename it to a proof type, document the sole production implementation, and add a test that a dummy implementation cannot reach the production commit path.
- **Acceptance check:** the production commit path cannot be called without the real pause guard; the one production implementation remains; the existing pause-before-commit and admission tests pass.

### P-15 — Complete the glossary and align it with the context map

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation / ubiquitous language
- **Evidence:** [glossary.md](../../design/glossary.md#L15-L22), [glossary.md](../../design/glossary.md#L114), [glossary.md](../../design/glossary.md#L145-L150), [glossary.md](../../design/glossary.md#L310), [glossary.md](../../design/glossary.md#L337), [glossary.md](../../design/glossary.md#L354-L360), [implementation-specification.md](../../design/implementation-specification.md#L7-L12)
- **What happens:** the glossary's six-crate table is correct, but it has no umbrella `Configuration` or `Credential` entry, leaves the `Export passphrase` and `TPM approval key` Rust type cells empty, and repeats two listener claims the code contradicts: `Validated config` says listeners cannot conflict, and `Listener provenance` says non-Ready listeners come from the unverified config after Ready-to-Locked or a failed reload.
- **Why it matters:** the glossary is the project's ubiquitous language. Missing terms and stale claims force readers back into module code, and the contradictions undermine the "one name per concept" rule.
- **Smallest fix:** fill the type cells; add or explicitly alias the umbrella terms; correct `Validated config` after P-08 and `Listener provenance` after A10-03; keep the six-crate table as the context map and make the implementation spec point to it rather than maintain a second, shorter table.
- **Acceptance check:** every table row has a definition, context and type or an explicit non-Rust marker; the listener claims match the runtime and the book; the context map matches the manifests; the implementation spec and glossary agree on six crates.

### P-16 — Share the config-digest text format

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [approval.rs](../../crates/iron-vault-store/src/approval.rs#L145-L151), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L836-L840), [client.rs](../../crates/iron-vault/src/cli/client.rs#L506)
- **What happens:** the store's `ConfigDigest::Display` and the admin protocol's `digest_text` both format `blake2b:` plus 64 lowercase hex digits. The admin result carries raw `[u8; 32]`, so the CLI cannot use the store's type without a public constructor.
- **Why it matters:** two formatting sites can drift, and the CLI's owner-visible digest could stop matching the summary and logs. This is a small but user-visible canonical format.
- **Smallest fix:** expose a public `ConfigDigest::from_bytes` (or a store formatting helper) and have the admin result/CLI use the store's `Display`; alternatively make `digest_text` delegate to a shared function.
- **Acceptance check:** one implementation of the `blake2b:` format; a test compares the admin/CLI output with `ConfigDigest::of(bytes).to_string()` and pins 64 lowercase hex digits.

### P-17 — Read the provider error before type-checking the rest of the token response

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose / cross-crate behaviour
- **Evidence:** [oauth_token_response.rs](../../crates/iron-vault-kinds/src/oauth_token_response.rs#L98-L110), [refresh.rs](../../crates/iron-vault/src/token_slots/refresh.rs#L104-L110)
- **What happens:** `TokenResponse::parse` deserializes the whole body into `RawTokenResponse` before reading `error`. A provider error body with a wrongly typed sibling, such as an `access_token` that is a number, fails as `Malformed` instead of reaching the `error` field. `RefreshFailure::of_response` maps that to `Unparseable`; for a `rotation = "never"` token slot, a refused refresh token is retried instead of reaching needs-login.
- **Why it matters:** a provider can answer a refused refresh with an error body that also contains a malformed success-looking field. The service then treats a refusal as an unparseable answer and may retry a token the provider has already rejected. The glossary's "any `error` field makes it a refusal" is not what the code does.
- **Smallest fix:** inspect the top-level `error` field before type-checking the success fields (for example, parse a small `{ error }` view first, then the success shape), preserving "any error field wins".
- **Acceptance check:** an error body with a wrongly typed sibling returns `Refused(InvalidGrant)`; the refresh path reaches needs-login for `rotation = "never"`; a server-error status still maps as before; the 16 KiB limit and escaped-token refusal remain.

### P-18 — Fix the three rustdoc warnings in `iron-vault`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [revocation.rs](../../crates/iron-vault/src/admin/revocation.rs#L10), [service_context.rs](../../crates/iron-vault/src/service_context.rs#L767), [client.rs](../../crates/iron-vault/src/upstream/client.rs#L11); validation result in [the validation log](03-validation-log.md#rustdoc-warnings)
- **What happens:** `cargo doc --workspace --no-deps` succeeds but reports three warnings: a public module doc links to the private `not_serving`, `ServiceContext::clock` links to a nonexistent `Self::with_clock`, and the upstream client module uses a redundant explicit link target.
- **Why it matters:** broken intra-doc links hide the intended explanation from the rendered manual, and a warning-clean documentation build is the cheapest guard against stale references. The rest of the workspace documents cleanly, so this is a small local defect rather than a documentation-system failure.
- **Smallest fix:** in `revocation.rs`, either make the referenced item public or replace the link with plain code text; in `service_context.rs`, link to the actual test hook or remove the claim; in `upstream/client.rs`, use `[`provider`]` without the explicit target.
- **Acceptance check:** `cargo doc --workspace --no-deps` emits no warnings for the workspace; the rendered `revocation`, `ServiceContext` and upstream-client pages contain no broken link.

## Preservation checks

The following properties must not regress while the findings above are fixed:

- **Dependency direction:** policy ← kinds ← store ← `iron-vault`; protocol ← store and signer; no crate depends on `iron-vault`. Keep the graph acyclic and update the implementation table only to match it.
- **Pure policy:** `iron-vault-policy` gains no I/O dependency; `scripts/check-policy-deps.py` remains in CI and its allow-list grows only with a documented no-I/O reason.
- **Pure kinds:** `iron-vault-kinds` gains no filesystem, network or storage dependency. The `RecordId::new_random` exception stays documented as a K1 item, not spread.
- **Store ownership of durable state:** record, manifest, approval and recipient encodings remain private to store; the binary uses the public vault/record/state-name APIs and does not re-seal or re-encode files.
- **TPM process separation:** only `iron-vault-tpm-signer` links `tss-esapi`, behind its `tpm` feature; `/usr/bin/iron-vault` never links `libtss2`; the protocol crate stays free of TPM and store dependencies.
- **One outbound client:** the single reqwest/rustls constructor, no ambient proxy, no redirects with credentials and the final check immediately before transport stay as reviewed in A13.
- **Approval order:** the store still reserves durably before signing, commits before publishing, and verifies the published pair; the binary still pauses admission before the commit. A fix for P-14 must not weaken the pause.
- **Admission model:** requests admitted before the pause still finish on their snapshot; a request's one load from the holder is still its admission.
- **Secret discipline:** redacted `Debug`, zeroizing buffers, no `Clone`/`Display`/serde for secret-bearing types except a documented, asserted exception; constant-time comparisons for tokens and digests.
- **Admin protocol:** canonical frames, ascending tags, peer credentials checked before the first byte, `0600` admin socket.
- **Test oracles:** the policy/kinds/store known-answer vectors, property tests, and the store's fault and power-cut suites stay; cross-crate fixes add tests at the seam they change.
- **Package and feature guards:** the Debian package still refuses a service binary listing features, `dev-mode` and `container` remain exclusive, and the release build has no development profile.

## Cross-references

Module guides own the local evidence and narrower fixes:

- K1-01 → P-06: [kinds-01 remediation](kinds-01-resolution-secret-types-remediation.md#k1-01--an-owner-entered-static-or-basic-secret-can-produce-an-unreadable-record)
- K2-02 → P-13: [kinds-02 remediation](kinds-02-oauth-remediation.md#k2-02--the-oauth-text-field-rule-is-duplicated-in-the-admin-list-decoder)
- K2-01 → P-17: [kinds-02 remediation](kinds-02-oauth-remediation.md#k2-01--a-provider-error-body-with-a-wrongly-typed-field-is-malformed-not-refused)
- P1-01 → P-08: [policy-01 remediation](policy-01-config-and-value-objects-remediation.md#p1-01--duplicate-listener-endpoints-pass-validation-and-collapse-at-runtime)
- P2-01 → P-09: [policy-02 remediation](policy-02-rate-callers-tokens-remediation.md#p2-01--rate-limit-buckets-start-at-the-config-check-instant-not-when-ready-begins)
- A8-01 → P-07: [iron-vault-08 remediation](iron-vault-08-service-context-core-remediation.md#a8-01--a-detached-check-or-approval-can-serve-a-snapshot-after-the-context-is-dropped)
- A10-03/A10-05 → P-08/P-15: [iron-vault-10 remediation](iron-vault-10-state-serving-listeners-remediation.md#a10-03--listener-provenance-and-the-documented-lock-behaviour-disagree-with-the-actual-listener-set)
- T1-03 → P-11: [tpm-protocol-01 remediation](tpm-protocol-01-protocol-remediation.md#t1-03--the-signable-message-table-is-duplicated-outside-the-shared-crate-cross-cutting)
- T2-01/T2-04 → P-10/P-12: [tpm-signer-01 remediation](tpm-signer-01-signer-remediation.md#t2-01--the-swtpm-test-harness-can-change-or-clear-a-real-tpm)
- S7-01/S5/S6 secret inventory → P-12: [store-07 remediation](store-07-migration-export-import-remediation.md), [store-05 remediation](store-05-identity-recipients-recovery-remediation.md), [store-06 remediation](store-06-initialization-reset-remediation.md)
- S4 admission marker → P-14: [store-04 remediation](store-04-approval-transaction-signers-remediation.md)

This guide deliberately does not restate module-local findings such as the store reset-on-unreadable-manifest issue, the current-thread runtime blocking, or the non-Linux gating; those remain in their module guides. The cross-crate review records only the seams where one crate's contract with another, or a project-level claim, is the defect.
