# T1 — remediation guide

## Scope

All eight source files of `iron-vault-tpm-protocol` (`lib.rs`, `blob.rs`, `frame.rs`, `pin.rs`, `request.rs`, `response.rs`, `wire.rs`, `tests.rs`): frame framing, the `IVTQ` request and `IVTR` response, the `IVTK` key blob, the TPM approval PIN and the BLAKE2b authorization value. The small cross-crate fixes named in T1-03 touch `iron-vault-store`'s payload encoders and `iron-vault-tpm-signer`'s message check; the service and signer reviewers own their own files.

## Findings

### T1-01 — `TpmApprovalPin::new` bypasses the PIN rules

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [pin.rs:60](../../crates/iron-vault-tpm-protocol/src/pin.rs#L60), [pin.rs:68](../../crates/iron-vault-tpm-protocol/src/pin.rs#L68), [pin.rs:76](../../crates/iron-vault-tpm-protocol/src/pin.rs#L76)
- **What happens:** `TpmApprovalPin::new` wraps any `String` without checking `MIN_PIN_SCALARS`, while `answered` and `from_entries` enforce the minimum. The doc says enrollment uses `from_entries` and prompt answers use `answered`, but nothing in the type prevents a future caller from using `new` for a prompt answer.
- **Why it matters:** the design says an answer shorter than six Unicode scalar values can never be the enrolled PIN, so it must be a wrong PIN and never reach the TPM ([tpm-approval-signer.md:361](../../design/tpm-approval-signer.md#L361)). A caller using `new` would spend a dictionary-attack try on an answer that cannot be right, which is exactly what the rule exists to prevent.
- **Smallest fix:** give `new` the same `text.chars().count() >= MIN_PIN_SCALARS` check, returning `Option<Self>`; keep `from_entries` for the equality and UTF-8 rules. There are no non-test callers of `new` outside this crate, and every test PIN is at least six characters, so the change is local. Alternatively make `new` `pub(crate)` and add a `#[cfg(any(test, feature = "test-support"))]` constructor for the integration tests that construct one directly.
- **Acceptance check:** a unit test shows `TpmApprovalPin::new("12345")` is `None`, `new("123456")` is `Some`, and a grep shows every prompt path still goes through `answered` or `from_entries` (`iron-vault/src/admin/owner_presence.rs:238`, `iron-vault/src/migration_authorization/method/tpm_pin.rs:108`, `iron-vault/src/admin/approver_add.rs:161`).

### T1-02 — `TpmKeyBlob::encode` allocates before checking the blob limit

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [blob.rs:49](../../crates/iron-vault-tpm-protocol/src/blob.rs#L49), [blob.rs:53](../../crates/iron-vault-tpm-protocol/src/blob.rs#L53), [blob.rs:54](../../crates/iron-vault-tpm-protocol/src/blob.rs#L54)
- **What happens:** `encode` appends the approver ID and all three key parts to a new `Vec`, then calls `check_len(out.len())`. A `TpmKeyParts` with large vectors therefore allocates the whole encoding before it is refused, unlike `decode`, which checks `bytes.len()` first ([blob.rs:62](../../crates/iron-vault-tpm-protocol/src/blob.rs#L62)).
- **Why it matters:** today's callers pass parts from a frame body bounded by 8192 bytes or from a blob bounded by 4096, so this is not wire-reachable amplification. The public `TpmKeyBlob::new` still accepts arbitrary parts, and "validate before you allocate" is the rule the crate applies everywhere else; keeping it here avoids a future caller turning a corrupt or hostile key into a large allocation.
- **Smallest fix:** sum the encoded length first — magic (4) + version (1) + `APPROVER_ID_LEN` + three `u64` prefixes (24) + each part's `len()`, with `checked_add` — and call `check_len` before building `out`. Then append as today.
- **Acceptance check:** `TpmKeyBlob::new(approver, TpmKeyParts { private: vec![0; MAX_TPM_KEY_BLOB_LEN], .. }).encode()` returns `TooLarge`, and the length check precedes the first append in the code (a unit test cannot observe the allocation, so the order is the check).

### T1-03 — The signable-message table is duplicated outside the shared crate (cross-cutting)

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [lib.rs:39](../../crates/iron-vault-tpm-protocol/src/lib.rs#L39) exports the key, signature and approver lengths only; [encoding.rs:21](../../crates/iron-vault-store/src/approval/encoding.rs#L21), [proof_payload.rs:25](../../crates/iron-vault-store/src/approval/proof_payload.rs#L25) and [proof_payload.rs:29](../../crates/iron-vault-store/src/approval/proof_payload.rs#L29) define the magics, and [message.rs:12](../../crates/iron-vault-tpm-signer/src/message.rs#L12) re-declares all three magics, versions and lengths.
- **What happens:** the service and the helper agree on the frame, blob and PIN through this crate, but not on the three messages the helper will sign. The store's encoders and the signer's `SIGNABLE` table are independent copies.
- **Why it matters:** the two copies must be changed together. A payload change that misses the signer is fail-closed (the helper answers `07`), but a widened signer entry would enlarge the signing oracle the design deliberately limits ([tpm-approval-signer.md:197](../../design/tpm-approval-signer.md#L197)). The crate is the only place both binaries can share the table, since the signer must not depend on the store.
- **Smallest fix:** add the three `(magic, version, length)` triples, or a `MessageKind` classifier, to `iron-vault-tpm-protocol`; have the store build its payloads from the constants and the signer's `is_signable` use the classifier. Keep the exact-length and exact-version checks; only the table moves.
- **Acceptance check:** a grep for `b"IVAP"`, `b"IVPP"` and `b"IVMA"` finds them only in `iron-vault-tpm-protocol` (plus design/docs and tests that spell out an example), and the signer's refusal tests for a wrong length, magic and version still pass.

### T1-04 — The limit boundaries and the response over-limit are untested

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [tests.rs:97](../../crates/iron-vault-tpm-protocol/src/tests.rs#L97) tests only `MAX_FRAME_LEN + 1`; [tests.rs:182](../../crates/iron-vault-tpm-protocol/src/tests.rs#L182) tests only a blob over the limit; the response round trips at [tests.rs:87](../../crates/iron-vault-tpm-protocol/src/tests.rs#L87) use tiny key parts.
- **What happens:** the suite never accepts a frame or blob of exactly the limit, never refuses a `Response` whose key parts would exceed `MAX_FRAME_LEN`, and never sweeps a truncated blob. `checked_len` ([frame.rs:37](../../crates/iron-vault-tpm-protocol/src/frame.rs#L37)) and `check_len` ([blob.rs:75](../../crates/iron-vault-tpm-protocol/src/blob.rs#L75)) are the guards that keep a length prefix from becoming an allocation; an off-by-one turning `<=` into `<` would pass every current test.
- **Why it matters:** the limits are the crate's main defence against a hostile length prefix, and the tests should pin the inclusive boundary in both directions, not only the refusal side.
- **Smallest fix:** add tests that (a) `read_frame` accepts a body of exactly `MAX_FRAME_LEN` and refuses `MAX_FRAME_LEN + 1`; (b) `TpmKeyBlob` encode/decode accepts a blob of exactly `MAX_TPM_KEY_BLOB_LEN` and refuses one byte more; (c) `Response::Created` with key parts over the frame limit returns `TooLarge` from `encode`; (d) `TpmKeyBlob::decode` errors for every prefix `blob[..n]`, `0 <= n < blob.len()`; (e) `Response::decode` on a valid `IVTQ` body returns `WrongMagic`; (f) `TpmApprovalPin::from_entries` with unequal-length entries returns `Differ`.
- **Acceptance check:** the new tests pass once added; changing either `<=` to `<` in `checked_len`/`check_len` makes at least one of them fail.

### T1-05 — The `TooLarge` doc and the frame-size comment are imprecise

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [lib.rs:61](../../crates/iron-vault-tpm-protocol/src/lib.rs#L61), [blob.rs:61](../../crates/iron-vault-tpm-protocol/src/blob.rs#L61), [frame.rs:12](../../crates/iron-vault-tpm-protocol/src/frame.rs#L12)
- **What happens:** `ProtocolError::TooLarge` says "nothing past the length was read" for both frames and blobs. `read_frame` can promise that, but `TpmKeyBlob::decode` receives an already-read slice and only refuses to parse it. `frame.rs`'s "A sign request … needs about 1 KiB" reads as a bound; a sign request's key parts are limited by the 4096-byte blob, so the frame bound is what matters.
- **Why it matters:** the design requires the 4096-byte limit to be checked before anything is read ([tpm-approval-signer.md:253](../../design/tpm-approval-signer.md#L253)), which only the caller's bounded file read can deliver; the store does it ([tpm.rs:155](../../crates/iron-vault-store/src/approval/approver_change/tpm.rs#L155)). The doc should not suggest the decoder itself stopped a file read.
- **Smallest fix:** in `TooLarge`, say that a frame is refused before its body is read and a blob before it is parsed; in `frame.rs`, give the real reason for 8192 (a maximal key blob plus a payload) or drop the size estimate.
- **Acceptance check:** the docs no longer claim a read guarantee the blob path cannot make, and a reader can tell that the file read must be bounded by the caller.

## Preservation checks

- Keep the "validate before copy" order in [`Reader::field`](../../crates/iron-vault-tpm-protocol/src/wire.rs#L39): the `u64` length is compared with the bytes remaining before `split_at` and `to_vec`, which is what keeps a hostile prefix from becoming an allocation or a panic.
- Keep the one-encoding rule in every decoder: magic, version, exact field order and `finish` rejecting trailing bytes ([wire.rs:51](../../crates/iron-vault-tpm-protocol/src/wire.rs#L51)). The service's signature verification depends on the helper and the store rebuilding the same payload bytes.
- Keep `TpmKeyBlob::decode`'s expected-approver check ([blob.rs:67](../../crates/iron-vault-tpm-protocol/src/blob.rs#L67)); it is what stops a blob copied under another approver's file name from being used for that approver.
- Keep `Request::decode` opaque about the message ([request.rs:44](../../crates/iron-vault-tpm-protocol/src/request.rs#L44)) and keep the signer's `is_signable` refusal before any TPM command; a shared constant table (T1-03) must not become a magic-only acceptance rule.
- Keep the secret types as they are: hand-written `Debug` ([pin.rs:88](../../crates/iron-vault-tpm-protocol/src/pin.rs#L88), [pin.rs:125](../../crates/iron-vault-tpm-protocol/src/pin.rs#L125)), no `Display` or `Serialize`, no `PartialEq` on `TpmAuthValue`, and `subtle::ConstantTimeEq` for the two PIN entries ([pin.rs:77](../../crates/iron-vault-tpm-protocol/src/pin.rs#L77)).
- Keep the zeroizing buffers: the frame body ([frame.rs:22](../../crates/iron-vault-tpm-protocol/src/frame.rs#L22)), the encoded request ([request.rs:55](../../crates/iron-vault-tpm-protocol/src/request.rs#L55)), the PIN ([pin.rs:53](../../crates/iron-vault-tpm-protocol/src/pin.rs#L53)) and the authorization value ([pin.rs:101](../../crates/iron-vault-tpm-protocol/src/pin.rs#L101)). The workspace's `blake2` `zeroize` feature ([Cargo.toml:21](../../Cargo.toml#L21)) must stay enabled: the hasher holds the PIN while it hashes.
- The `TpmKeyParts`/`TpmKeyBlob` derived `Debug` prints the wrapped private area; the design calls both TPM areas non-secret ([tpm-approval-signer.md:240](../../design/tpm-approval-signer.md#L240)), so this is not a disclosure today. If that assumption ever changes, hand-write `Debug` to print lengths only.
- The authorization-value known answer ([pin.rs:144](../../crates/iron-vault-tpm-protocol/src/pin.rs#L144)) matches an independent Python BLAKE2b computation; keep it as the cross-implementation check for the persona and input order.

## Cross-references

- **T2, `iron-vault-tpm-signer`:** `message.rs`'s `SIGNABLE` table is the duplicate in T1-03; `helper/tpm.rs` is the consumer that must keep every no-authorization refusal before the authorized `TPM2_Sign`. Its `DeadlineReader` ([connection.rs:59](../../crates/iron-vault-tpm-signer/src/helper/connection.rs#L59)) wraps the socket read with an absolute deadline; the service's `ask` ([tpm_helper.rs:110](../../crates/iron-vault/src/service_context/tpm_helper.rs#L110)) uses per-read socket timeouts instead, which a byte-dripping helper can stretch past the design's 30 seconds. Systemd's `RuntimeMaxSec=30` bounds the deployed instance, but the service review (A8/A10) should confirm the intended total deadline.
- **S4, `iron-vault-store`:** `read_tpm_key_blob` already bounds the file read with `MAX_TPM_KEY_BLOB_LEN` ([tpm.rs:155](../../crates/iron-vault-store/src/approval/approver_change/tpm.rs#L155)) and handles `TpmKeyBlob::encode` failure ([tpm.rs:119](../../crates/iron-vault-store/src/approval/approver_change/tpm.rs#L119)); T1-05's doc fix should name that caller-side bound.
- **Design:** the normative sources for every format are [tpm-approval-signer.md, "The TPM key blob"](../../design/tpm-approval-signer.md#the-tpm-key-blob), ["Helper protocol"](../../design/tpm-approval-signer.md#helper-protocol) and ["The approval PIN"](../../design/tpm-approval-signer.md#the-approval-pin); the field conventions are [storage-formats.md, "Conventions"](../../design/storage-formats.md#conventions). No conflict was found between the code and those sections.
- **Prior global findings:** none of the coordinator's listed global findings concerns this crate; the TPM release-status wording and the licence/crate-inventory findings live in the top-level docs and are outside T1.
