# S1 — remediation guide

## Scope

This guide covers the vault aggregate and its record/manifest formats: `iron-vault-store/src/lib.rs`, `vault.rs`, the `vault/` submodules (create, load, write, report, payload fixture and their tests), `manifest.rs`, `manifest/encoding.rs`, `record.rs`, `record/resolved.rs`, `record/encoding.rs` and its tests, `wire.rs`, `sealed.rs`, `mac_file.rs` and `partial_restore.rs`. It does not cover durable filesystem primitives (`durable.rs`, S2), approval state (S3) or migration bundles (S7), except where the vault code maps their errors.

## Findings

### S1-01 — Record writes are not bounded by `MAX_RECORD_FILE_LEN`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [write.rs:456](../../crates/iron-vault-store/src/vault/write.rs#L456), [load.rs:22](../../crates/iron-vault-store/src/vault/load.rs#L22), [load.rs:101](../../crates/iron-vault-store/src/vault/load.rs#L101), [storage-formats.md:158](../../design/storage-formats.md#L158)
- **What happens:** `seal_record` encodes, seals and names the record file, then `write_record_file` commits it, with no check that the sealed bytes are within `MAX_RECORD_FILE_LEN`. The reader enforces that limit on every open, so a record sealed beyond 64 KiB is written successfully and reported as `Unreadable` the next time the vault opens.
- **Why it matters:** It breaks the format invariant "a record file is at most `MAX_RECORD_FILE_LEN` on disk" and turns an accepted write into a record the service will not load or export. Current admin callers cap origins (32), scopes (64), secrets (8 KiB) and definitions (16 KiB), so the design's stated maximum stays under the limit; a store-level caller bypassing those caps, or a future kind with larger fields, can hit it. The manifest and approval-state formats bound their outputs by entry and approver counts, so this is the missing half of an otherwise consistent rule.
- **Smallest fix:** After `seal` in `seal_record`, refuse when `bytes.len() as u64 > MAX_RECORD_FILE_LEN` with a dedicated `VaultError` variant (for example `RecordTooLarge { len, limit }`), before returning a `SealedRecord`. No other layer needs to change; the existing `MAX_RECORD_PLAINTEXT` remains the read-side backstop.
- **Acceptance check:** A test in `vault/write_tests.rs` that adds a record whose origins are large enough (for example 300 distinct valid hosts) and asserts the new error, that the fault filesystem trace has no `CreatePrivate`, `Rename` or `RemoveFile`, and that no record file appears. A second boundary test can assert that a record sealed at exactly `MAX_RECORD_FILE_LEN` still writes and reopens healthy.

### S1-02 — A pre-change directory-fsync refusal is reported as `CommitUncertain`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [write.rs:396](../../crates/iron-vault-store/src/vault/write.rs#L396), [durable.rs:139](../../crates/iron-vault-store/src/durable.rs#L139), [durable.rs:260](../../crates/iron-vault-store/src/durable.rs#L260), [approval/state.rs:660](../../crates/iron-vault-store/src/approval/state.rs#L660), [vault.rs:199](../../crates/iron-vault-store/src/vault.rs#L199)
- **What happens:** `durable_replace` calls `dir_sync_supported` before touching the filesystem. On `cfg(not(unix))` that returns `WriteStep::SyncDir` with `Unsupported`, so nothing is created or renamed. `commit_manifest` maps every `SyncDir` failure to `VaultError::CommitUncertain`, whose message says the new manifest "was renamed into place". `Vault::create` uses the same path, and approval-state writes have the same mapping.
- **Why it matters:** On a platform without directory fsync the service is told a commit may have happened when the old state is provably intact, and it blocks further writes until a reopen. That is a misleading error class on an advertised platform family, and it hides whether a retry is safe. On Unix (the tested platform) the mapping is correct because `sync_dir` can only fail after the rename.
- **Smallest fix:** Give the pre-change capability refusal its own error identity in `durable` (for example `WriteStep::Unsupported` or a distinct `WriteError` variant) and map only the post-rename `SyncDir` failure to `CommitUncertain` in `commit_manifest` and `approval/state.rs::replace_file`. Alternatively have the callers call `ensure_dir_sync_supported` first and map its failure to `VaultError::Write`/`ApprovalStateError::Write`.
- **Acceptance check:** A `cfg(not(unix))` test (or a test seam that makes the platform-capability check fail before the durable write) shows `Vault::create` and a subsequent `add` returning `Write`, not `CommitUncertain`, and no manifest at the path; the same check for approval-state `replace_file`. A `StoreFs` double whose `sync_dir` merely returns `Unsupported` is not a valid substitute: on Unix that failure comes after the rename and must remain `CommitUncertain`.

### S1-03 — `MAX_RECORD_FILE_LEN`'s doc comment predates OAuth records

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [load.rs:16](../../crates/iron-vault-store/src/vault/load.rs#L16), [storage-formats.md:158](../../design/storage-formats.md#L158), [oauth_tests.rs:390](../../crates/iron-vault-store/src/record/encoding/oauth_tests.rs#L390)
- **What happens:** The comment describes "a v0 record" as a name, "a few origins" and "a static key or a Basic username and password", calls the result "a few KiB at most", and says 64 KiB "leaves room for later kinds' private keys and certificates". The current code also reads and writes OAuth client and account records, and the design's own size estimate for a maximal account record is about 45 KiB sealed; the size test near `oauth_tests.rs:390` confirms the real boundary.
- **Why it matters:** A maintainer reading the comment can underestimate the current headroom and miss that the limit is already largely consumed by an existing kind. The limit itself is correct; the explanation is stale.
- **Smallest fix:** Rewrite the comment to say the limit covers every current kind, note the ~45 KiB sealed account-record estimate and the ~23 KiB client-record estimate from `storage-formats.md`, and refer to the size tests rather than calling the limit future-proofing for later kinds.
- **Acceptance check:** Comment inspection against [storage-formats.md § Size limit](../../design/storage-formats.md#L158).

### S1-04 — `ResolvedCredential`'s doc says only `resolve` builds one

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [resolved.rs:14](../../crates/iron-vault-store/src/record/resolved.rs#L14), [record.rs:107](../../crates/iron-vault-store/src/record.rs#L107)
- **What happens:** The doc says "Only `CredentialRecord::resolve` builds one, from its own material and its own origins", but `CredentialRecord::resolve_token` builds the same type at `record.rs:107` from the account record's token resolution and the account's own origins.
- **Why it matters:** The safety property ("the value and origins cannot come from different records") is true for both methods, but a reader auditing the construction sites is told about only one. A future constructor could be added beside `resolve_token` without the doc prompting a check.
- **Smallest fix:** Change the sentence to name both `resolve` and `resolve_token`, and keep the invariant wording: each builds from its own record's material and its own permitted origins.
- **Acceptance check:** Doc inspection; a search for `ResolvedCredential::new` shows the two construction sites, both in the record module.

### S1-05 — The write module's numbered prepare order differs from `prepare`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [write.rs:9](../../crates/iron-vault-store/src/vault/write.rs#L9), [write.rs:287](../../crates/iron-vault-store/src/vault/write.rs#L287), [write.rs:295](../../crates/iron-vault-store/src/vault/write.rs#L295), [write.rs:308](../../crates/iron-vault-store/src/vault/write.rs#L308)
- **What happens:** The module doc lists "1. check the manifest on disk is the one held; 2. read the approval state's state generation; 3. seal the new record; 4. build and seal the next manifest". `prepare` seals the record first and only then calls `prepare_sealed`, which checks the disk manifest and reads the approval generation.
- **Why it matters:** The order is not observable in a successful write, but it matters when reasoning about which error wins and about how much work precedes a stale-manifest refusal. The function's own doc at `write.rs:287` is accurate, so the module-level list contradicts its neighbour.
- **Smallest fix:** Reorder the module list to seal the record first, then check the disk manifest, read the approval state and build the next manifest; or drop the numbering and describe the preparation as "seal the record; verify the disk manifest and approval state; build the next manifest" without implying an execution sequence.
- **Acceptance check:** Doc inspection against the body of `prepare`/`prepare_sealed`.

## Preservation checks

- Keep the MAC'd-file reading order: size limit, truncation, magic and version, constant-time MAC, then vault ID parsing and decryption. [mac_file.rs:82](../../crates/iron-vault-store/src/mac_file.rs#L82) and its approval/inventory users depend on it.
- Keep the design-pinned known answers and the rejection of every bit flip, a public-key-only forgery and another vault's manifest. [manifest.rs:366](../../crates/iron-vault-store/src/manifest.rs#L366) and [storage-formats.md:316](../../design/storage-formats.md#L316).
- Keep digest-before-decrypt in record loading: a file whose digest differs is `Substituted` and is never passed to `age`. [load.rs:101](../../crates/iron-vault-store/src/vault/load.rs#L101).
- Keep the write order (new record file, manifest rename as the single commit point, superseded-file removal) and the at-most-one-unindexed-file guarantee. [write.rs:341](../../crates/iron-vault-store/src/vault/write.rs#L341) and the crash/fault tests in [write_tests.rs](../../crates/iron-vault-store/src/vault/write_tests.rs).
- Keep the partial-restore refusal at open, approval-state load and every write, with the file, expected generation and found generation named and no automatic repair. [partial_restore.rs:93](../../crates/iron-vault-store/src/partial_restore.rs#L93) and [restore_tests.rs](../../crates/iron-vault-store/src/vault/restore_tests.rs).
- Keep one canonical encoding per record and manifest, the v1 reader restricted to static/Basic tags, and the upgrade preserving record ID, name, kind, material and origins. [encoding.rs:193](../../crates/iron-vault-store/src/record/encoding.rs#L193), [manifest/encoding.rs:40](../../crates/iron-vault-store/src/manifest/encoding.rs#L40) and [upgrade_tests.rs](../../crates/iron-vault-store/src/vault/upgrade_tests.rs).
- Keep state/file name validation and the digest-prefix file-name binding: `StateFileName` rejects separators, leading dots and the lock name, and `record_parts` accepts only the exact lowercase `record-<v4 UUID>-<16 lowercase hex>.age` form. [state_file_name.rs:61](../../crates/iron-vault-store/src/state_file_name.rs#L61), [state_file_name.rs:169](../../crates/iron-vault-store/src/state_file_name.rs#L169) and [vault.rs:457](../../crates/iron-vault-store/src/vault.rs#L457).
- Keep the secret-type rules: `VaultIdentity`, `CredentialRecord`, `Vault` and `ResolvedCredential` stay non-`Clone`, non-`Display`, non-serializable, with redacted `Debug`, and the `Arc<VaultIdentity>` exception remains documented and reviewed. [secret_types_tests.rs:26](../../crates/iron-vault-store/src/secret_types_tests.rs#L26).

## Cross-references

- S2 (durable I/O and locks): S1-02 depends on distinguishing a pre-change `dir_sync_supported` refusal from a post-rename directory-sync failure in `durable.rs`; S1-01's read-side limit is the same `read_state_file` cap.
- S3 (approval state): the approval-state writer has the same `SyncDir`-to-`WriteUncertain` mapping at `approval/state.rs:660`; the fix should be applied consistently.
- S7 (migration/export/import): export and import already enforce `MAX_RECORD_FILE_LEN` on copied record files; S1-01 keeps the writer from producing a file those paths must refuse.
- IT2 (credential integration tests): `crates/iron-vault/tests/credentials/damaged_neighbours.rs` exercises the open/write damage isolation this unit provides and should remain green through any S1-01 change.
- K1 (credential kinds): the material field bounds measured by `record/encoding/oauth_tests.rs` are the inputs to S1-01's sealed-size estimate.
