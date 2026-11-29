# S5 — remediation guide

## Scope

`iron-vault-store` identity and recipient layer: `passphrase.rs`, `envelope.rs`, `stanza.rs`, `vault_identity.rs`, `vault_id.rs`, `recipient.rs`, `recipient_inventory.rs` with `recipient_inventory/{change,encoding,tests}`, `rewrap.rs` with `rewrap/tests.rs`, `recovery.rs` with `recovery/tests.rs`, `recovery_record.rs` with `recovery_record/tests.rs`, `permitted_origins.rs`, `inventory_check.rs` with `inventory_check/tests.rs`, `replace_operational.rs` with `replace_operational/tests.rs`, and `secret_types_tests.rs`. The normative sources are `design/recipients.md`, `design/recovery.md`, `design/recovery-unlock.md`, `design/storage-formats.md`, `design/secret-handling.md` and specification §12 and §14.

## Findings

### S5-01 — The new operational passphrase envelope is written before its form is checked

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose / Performance/security
- **Evidence:** [`NewOperational`](../../crates/iron-vault-store/src/replace_operational.rs#L184), [`write_envelope`](../../crates/iron-vault-store/src/replace_operational.rs#L245), [`replace_operational_identity`](../../crates/iron-vault-store/src/replace_operational.rs#L205)
- **What happens:** `replace_operational_identity` takes `new.envelope` as an arbitrary byte slice and writes it to `operational.age` by `write_passphrase_envelope`. The only check is a byte-for-byte read-back ([replace_operational.rs:247](../../crates/iron-vault-store/src/replace_operational.rs#L247)), which any bytes pass. A malformed envelope within the 1 KiB bound is written, read back equal, and the retire step then removes every other `operational` recipient, leaving only the new recipient enrolled. An oversized envelope is written and then refused by the bounded read-back, so the function stops before retire, but the old `operational.age` is already replaced and the old operational recipient is still enrolled with no envelope for it. Either way the passphrase path is dead: the new passphrase does not open the written bytes, and the old envelope is gone. The recovery key still opens the vault, so this is not data loss, but it is a durable loss of one way in.
- **Why it matters:** the documented contract at [replace_operational.rs:181](../../crates/iron-vault-store/src/replace_operational.rs#L181) ("must be the pair") is the only protection, and it is easy to break from the service's recovery-unlock setup. The failure is not detectable at the point of recovery because the store never holds the new passphrase.
- **Smallest fix:** at the top of `replace_operational_identity`, reject an envelope longer than `MAX_PASSPHRASE_ENVELOPE_LEN` and reject a header that is not exactly one in-bound scrypt stanza, using the existing `passphrase::check_header` (or a small `pub(crate) fn check_passphrase_envelope(bytes) -> Result<(), EnvelopeError>` calling the length check and `check_header`). Do this before the enroll step, so nothing is written. A mismatch between a *valid* envelope and `new.identity` remains the caller's documented contract, because the passphrase is not available to the store.
- **Acceptance check:** a test that calls `replace_operational_identity` with `b"not an envelope"` and with a buffer over `MAX_PASSPHRASE_ENVELOPE_LEN` returns a typed error, leaves `identity.age`, `operational.age` and `recipients.age` byte-identical, and leaves both the old passphrase and the recovery key able to open the vault. Existing `replace_operational/tests.rs` sweeps still pass.

### S5-02 — Two X25519 public-key wrappers duplicate the same parsing and ordering logic

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [`RecipientKey`](../../crates/iron-vault-store/src/recipient.rs#L22), [`VaultPublicKey`](../../crates/iron-vault-store/src/vault_identity.rs#L107)
- **What happens:** both types hold the canonical Bech32 text and an `x25519::Recipient`, and both implement `from_recipient`, `as_age`, `FromStr` through the same `age` parser, `Display`, `Debug`, `PartialEq`/`Eq` by encoded text, `PartialOrd`/`Ord` by encoded text and `Hash` by encoded text. `ParseRecipientKeyError` and `ParseVaultPublicKeyError` are likewise the same shape. The duplication is roughly ninety lines of security-relevant formatting code that must stay in step.
- **Why it matters:** a change to one wrapper's canonical form, error mapping or ordering would silently make the other disagree, and the two are compared and sorted in inventory and manifest paths. The semantics are distinct (a vault's own key versus a recipient of an envelope), so the public types should remain distinct, but the mechanics need not be.
- **Smallest fix:** add a crate-private `AgePublicKey { encoded: String, recipient: x25519::Recipient }` with the one `FromStr`/`Display`/`Debug`/`Eq`/`Ord`/`Hash`/`as_age` implementation; make `RecipientKey` and `VaultPublicKey` newtypes over it (or keep their public wrappers and delegate every impl), and keep their distinct parse-error types through `map_err`. While there, consider one crate-private `fn only_x25519_or_grease(kinds: &[StanzaKind])` helper, since the same rule is expressed in `sealed.rs`, `envelope.rs` and `inventory_check.rs`.
- **Acceptance check:** the existing `recipient_key_round_trips_through_its_string`, `uppercase_encoding_parses_to_the_same_key`, `recipient_key_rejects_non_keys`, `keys_order_by_their_encoding` and `public_key_round_trips_through_its_string` tests pass unchanged, and a search shows one `FromStr` body for the Bech32 key format.

### S5-03 — The 74-byte secret-text length is copied in three files

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [passphrase.rs:61](../../crates/iron-vault-store/src/passphrase.rs#L61), [envelope.rs:43](../../crates/iron-vault-store/src/envelope.rs#L43), [export_identity.rs:32](../../crates/iron-vault-store/src/export_identity.rs#L32)
- **What happens:** each module defines its own `const SECRET_TEXT_LEN: usize = 74` for the same `age` `AGE-SECRET-KEY-1…` text: the operational identity in `passphrase.rs`, the vault identity in `envelope.rs`, and the exported identity in `export_identity.rs`. The passphrase and envelope copies are in this unit; the export copy is the S7 consumer of the same format.
- **Why it matters:** the value is fixed by `age`'s key format and is the plaintext bound at every unwrap. Three independent constants invite a partial change (one module accepting a different plaintext length and silently reinterpreting an identity as a different secret), and the existing known-answer tests would not catch a divergence between two of them.
- **Smallest fix:** one `pub(crate) const SECRET_TEXT_LEN: usize = 74` beside the identity text helpers (for example in `vault_identity.rs` or `recipient.rs`), re-exported for the crate, used by `passphrase.rs`, `envelope.rs` and `export_identity.rs`.
- **Acceptance check:** a search finds the literal `74` only in the one constant (and its documentation) in those modules; the passphrase, envelope and export round-trip and malformed-plaintext tests pass unchanged.

### S5-04 — `RecoveryCheckReadError` repeats the `ReadError` label mapping

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [recovery_record.rs:211](../../crates/iron-vault-store/src/recovery_record.rs#L211), [durable.rs:124](../../crates/iron-vault-store/src/durable.rs#L124)
- **What happens:** `RecoveryCheckReadError::error_kind_label` matches `ReadError::Io`, `ReadError::TooLarge` and `ReadError::NotARegularFile` and returns the same labels as `ReadError::error_kind_label`. Only the `Decode` arm is new.
- **Why it matters:** the two copies are exactly equal today, but a new `ReadError` variant (or a change to one label) must be made in both places, and the audit log uses these labels. The diverging copy would produce inconsistent audit records rather than a compile error.
- **Smallest fix:** delegate:
  ```rust
  match self {
      Self::Read(read) => read.error_kind_label(),
      Self::Decode(decode) => ErrorKindLabel::fixed(decode.label()),
  }
  ```
  `RecoveryCheckRecordError::TooLarge` already labels itself `too_large`, so the merged arm in the current match is unnecessary.
- **Acceptance check:** `an_unusable_record_has_a_label_without_file_text` in `recovery_record/tests.rs` passes unchanged, and `ReadError`'s label logic exists in one place.

### S5-05 — `AddsOperational` says only `init` enrolls an operational recipient

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [change.rs:38](../../crates/iron-vault-store/src/recipient_inventory/change.rs#L38), [`with_operational`](../../crates/iron-vault-store/src/recipient_inventory/change.rs#L141), [recovery-unlock.md step 2](../../design/recovery-unlock.md#L149)
- **What happens:** the `AddsOperational` doc comment says "Only `init` enrolls it", and its user-facing message is "only init enrolls an operational recipient". `with_operational` in the same module exists precisely because a recovery unlock's enroll step adds a second `operational` recipient, and `recovery-unlock.md` step 2 describes that enroll. The refusal is still correct for the public `RecipientChange::Add` path (no admin command may add one), but the statement about who enrolls operational recipients is false.
- **Why it matters:** an internal invariant described inaccurately invites a future change to remove the `with_operational` exception or to add a public path on the strength of the wrong comment. The message would also mislead an operator if the refusal ever surfaced.
- **Smallest fix:** reword the comment and error to distinguish the public change rule from the store-only path, for example "`recipient add` never enrolls an operational recipient; only `init` and a recovery unlock's store-only enroll step do." Update the corresponding `recipients.md` sentence only if the design wants the rule stated in one place.
- **Acceptance check:** no comment or message in `change.rs` claims that `init` is the only enroller; the `with_operational` and `AddsOperational` docs agree with `design/recovery-unlock.md` step 2 and with `design/recipients.md`'s "How other commands see recipients" bullet.

### S5-06 — The inventory check's completion write paths have no fault test

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose (test coverage)
- **Evidence:** [`complete_staged`](../../crates/iron-vault-store/src/inventory_check.rs#L176), [`a_failed_settle_is_a_write_error`](../../crates/iron-vault-store/src/inventory_check/tests.rs#L172)
- **What happens:** `check_recipient_inventory` has two write paths that finish a committed change: `complete_staged`'s `durable_replace` of `recipients.age` followed by `durable_remove` of `recipients.age.staged`, and `settle_staged`'s remove. Only the settle remove has a fault test. A failure of the replace leaves `recipients.age` old (or new, on the `SyncDir` step) and the staged file present; a failure of the remove leaves the current inventory new and the staged file present. The rewrap tests exercise a successful completion after a crash, not a failure during the completion.
- **Why it matters:** the design promises that a committed change is finished by the next inventory check and that a damaged/absent current inventory is never repaired by guessing. The recovery path's failure behaviour (both files left, a later check settles) is a specified state and needs a boundary test so a later refactor cannot silently drop the staged file or half-replace the inventory.
- **Smallest fix:** add a fault test that arranges `recipients.age` damaged or missing and `recipients.age.staged` matching the envelope, fails the first `durable_replace` of `recipients.age` (and, separately, the `durable_remove` of the staged file), and asserts `InventoryCheckError::Write`, both files still present (or the specified survivor), and a following unfaulted `check_recipient_inventory` completes with `ChangeRecovery::Completed`. `FaultFs::fail_first`/`fail_call` already supports this.
- **Acceptance check:** the new tests pass and fail if either write in `complete_staged` is removed or reordered so the staged file is deleted before the replacement is durable.

## Preservation checks

- `PASSPHRASE_WORK_FACTOR` stays 18 and `MAX_PASSPHRASE_WORK_FACTOR` stays 20; opening refuses a higher factor from the header before scrypt, and the timing tests in `passphrase.rs` keep proving it.
- `MAX_PASSPHRASE_ENVELOPE_LEN` (1 KiB) and `MAX_IDENTITY_ENVELOPE_LEN` (16 KiB) stay enforced on every read path, including `read_state_file` and the pre-open header checks; a planted file never drives an unbounded read.
- Identity and passphrase envelopes keep exactly the stanza shapes in `storage-formats.md`: `identity.age` holds X25519 and at most one grease stanza and never scrypt; `operational.age` holds exactly one scrypt stanza and no other; `unwrap_identity` and `open_passphrase_envelope` refuse the other shape before key work.
- The inventory file stays `IVRF`/1 with payload `IVRP`/1, the `iv-recipients-v1` persona and 34-byte domain tag, a BLAKE2b-256 envelope digest, 2–64 entries in ascending key order, the role codes 1/2/3/6 and the label/time rules; `KIND.open` keeps checking size, magic/version, the constant-time MAC (before decrypt), the vault ID and the payload/header vault-ID equality.
- `check_recipient_inventory` keeps its first-match order: unreadable envelope, matching current (settle staged), matching staged (complete), otherwise the first damage of the current inventory with nothing written; a damaged inventory is never rebuilt.
- The recipient change keeps the order stage → envelope (commit) → read back → inventory → cleanup, and `committed()` keeps `No` before the envelope rename, `Unknown` at the directory fsync/read back, and `Yes` at inventory/cleanup; only `identity.age` and `recipients.age` change, and the staged file is always removed on success.
- The recovery unlock keeps enroll → passphrase write/read back → retire, with both rewraps proved with the new operational identity and the recovery key, and `vault_passphrase()` keeps `Old` for any enroll failure, `Either` at the passphrase directory fsync/read back and `New` at any retire failure.
- The recovery key's text stays out of every state file; `RecoveryKey::generate` drops the identity and `RecoveryKeySecret` stays redacted and non-cloneable, and `recovery/tests.rs` keeps searching the whole state directory for the key text.
- `RecipientKey` and `VaultPublicKey` stay canonical lowercase `age1…` text with uppercase parsing accepted; the inventory decoder keeps refusing uppercase or non-canonical key text.
- `PermittedOrigins` stays non-empty and ordered, and a record's origins keep being encoded in ascending order.
- `VaultId::from_bytes` keeps refusing anything but a version 4, RFC 9562 variant UUID; `UtcSecond` keeps its 1970–9999 range, whole-second and UTC-only rules, and the record keeps the fixed two-line encoding and refusal of unknown keys.
- The compile-time assertions and `Debug`/scan checks in `secret_types_tests.rs` stay green; no `Clone`, `Display`, serialization, shared owner or process-wide cache is added to a secret-bearing type.

## Cross-references

- S2 (`durable.rs`, `read_state_file`, `durable_replace`, `sweep_stale_temps`): the commit-point and read-back semantics this unit relies on, and the stale-temp behaviour that can delay the inventory check's promised completion until the startup sweep.
- S3/S4: the software signer key envelope uses the same `seal_scrypt_file`/`open_scrypt_file` and `MAX_PASSPHRASE_WORK_FACTOR`; `check_approver_key_form` shares `check_header`.
- S6 (init) and S7 (import/export): `write_checked_inventory` computes the digest from the read-back envelope, and `open_exported_identity` uses the shared scrypt helpers; the `SECRET_TEXT_LEN` copy in `export_identity.rs` should be changed with S5-03.
- A4/A9 and the service's recipient commands: the service must keep calling `apply_configured` before prompts and `check_recipient_inventory` before every change, because `rewrap_identity` re-applies only the parts of the independence rule that do not need the configured host unlock key.
- Global finding: the implementation specification's licence statement remains Apache-2.0 while the workspace is MPL-2.0; every reviewed file carries the MPL-2.0 SPDX header.
