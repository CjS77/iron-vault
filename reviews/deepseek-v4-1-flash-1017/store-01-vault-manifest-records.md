# S1 — Vault, manifest and records

- Crate: `iron-vault-store`
- Review unit: `lib.rs`; `vault.rs` and `vault/**` (`create`, `load`, `write`, `report`, payload fixture, tests, write tests, restore tests, upgrade tests, OAuth write tests); `manifest.rs` and `manifest/encoding.rs`; `record.rs`, `record/resolved.rs`, `record/encoding.rs` and its tests; `wire.rs`; `sealed.rs`; `mac_file.rs`; `partial_restore.rs`
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`deepseek-v4-1-flash-1017`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 5/5 | The `Vault` aggregate, record entity and manifest value objects enforce their invariants; the store/policy seam and the `Arc<VaultIdentity>` exception are explicit and documented. |
| Fit for purpose | 4/5 | Opening, damage isolation, crash-safe writes, record upgrades and partial-restore refusal are complete and tested; the record writer does not enforce its own file-size invariant, and one error class is wrong on non-Unix platforms. |
| Parsimony | 5/5 | Small, direct modules with no speculative abstraction or dead configuration; the shared frame, reader and naming helper are used everywhere they should be. |
| DRY | 5/5 | One MAC'd-file frame, one wire reader and one record-file naming helper; per-format error enums are deliberate mappings of one shared wire error, not divergent validation. |
| Performance/security | 4/5 | MAC-before-decrypt, digest-before-decrypt, bounded reads, canonical encodings, constant-time MAC comparison and redacted errors are all present; the writer leaves `MAX_RECORD_FILE_LEN` unenforced, and a pre-change directory-fsync refusal is misreported as an uncertain commit. |
| Documentation | 4/5 | Module docs, format links and error documentation are extensive and usually exact; a few comments lag the code (record-size rationale, how `ResolvedCredential` is built, the documented prepare order). |
| Design intent | 4/5 | The implementation follows storage-formats and specification §13 closely, including known-answer MAC vectors, state-generation rules and the v1→v2 upgrade; the record-size write invariant and non-Unix `CommitUncertain` semantics are edge deviations. |

**Module overall:** 4.4/5 (mean of the seven axes).

## Assessment

The unit owns the vault aggregate and the on-disk formats for records and the manifest: it opens a locked state directory, authenticates the manifest with a key derived from the vault identity, loads each listed record by its digest-named file, isolates damage per record, and writes records through a fixed crash-safe sequence whose commit point is the manifest replacement. It also supplies the record and manifest payload codecs, the MAC'd-file frame, the partial-restore check and the v1→v2 record upgrade.

The strongest parts are the security framing and the evidence. The MAC is checked in constant time before decryption; digest checks happen before `age` sees a record; file-name binding uses the digest prefix; every decoder enforces one canonical encoding and bounded lengths; errors carry names and kinds, never secret bytes. Known answers pin the MAC construction to the design document, and the fault/crash tests enumerate every filesystem step.

The weaknesses are narrow. The record writer does not enforce `MAX_RECORD_FILE_LEN`, so a store-level caller could commit a record the next open reports as unreadable. `commit_manifest` calls a pre-change directory-fsync refusal `CommitUncertain`. A few doc comments lag the code. No authorization bypass, secret disclosure, path traversal or panic on hostile input was found.

## Key findings

- **Low/confirmed — Record writes are not bounded by `MAX_RECORD_FILE_LEN`.** [write.rs](../../crates/iron-vault-store/src/vault/write.rs#L456) seals and names a record without checking the sealed length, while [load.rs](../../crates/iron-vault-store/src/vault/load.rs#L22) and [load.rs:101](../../crates/iron-vault-store/src/vault/load.rs#L101) read it back under the 64 KiB limit; a large enough origins set therefore commits a file the next open reports as `Unreadable`. Current admin callers cap origins and fields, so this is not reachable through today's service API.
- **Low/confirmed — A pre-change directory-fsync refusal is reported as `CommitUncertain`.** [write.rs:396](../../crates/iron-vault-store/src/vault/write.rs#L396) maps every `WriteStep::SyncDir` failure to `CommitUncertain`, but on a platform without directory fsync [durable.rs:260](../../crates/iron-vault-store/src/durable.rs#L260) fails before creating or renaming anything; the same pattern exists in [approval/state.rs:660](../../crates/iron-vault-store/src/approval/state.rs#L660). The error claims a rename that did not happen. `cross-cutting` with S2/S3.
- **Low/confirmed — `MAX_RECORD_FILE_LEN`'s doc comment predates OAuth records.** [load.rs:16](../../crates/iron-vault-store/src/vault/load.rs#L16) describes only v0 static/Basic records and says 64 KiB "leaves room for later kinds", while an OAuth account record at the design's field bounds is about 45 KiB sealed ([storage-formats.md:158](../../design/storage-formats.md#L158)); the existing size tests in [oauth_tests.rs:390](../../crates/iron-vault-store/src/record/encoding/oauth_tests.rs#L390) describe the real boundary.
- **Low/confirmed — `ResolvedCredential`'s doc says only `resolve` builds one.** [resolved.rs:14](../../crates/iron-vault-store/src/record/resolved.rs#L14) says only `CredentialRecord::resolve` builds a `ResolvedCredential`, but `CredentialRecord::resolve_token` also does at [record.rs:107](../../crates/iron-vault-store/src/record.rs#L107).
- **Low/confirmed — The write module's numbered prepare order differs from `prepare`.** [write.rs:9](../../crates/iron-vault-store/src/vault/write.rs#L9) lists check-manifest, read-approval, seal-record, build-manifest as steps 1–4, but [write.rs:295](../../crates/iron-vault-store/src/vault/write.rs#L295) seals the record before `prepare_sealed` performs the manifest and approval checks at [write.rs:308](../../crates/iron-vault-store/src/vault/write.rs#L308). The behaviour is safe; the documented order is not the one the code takes.
- **Preservation/confirmed — MAC'd control files are checked before decryption and pinned to the design.** [mac_file.rs:82](../../crates/iron-vault-store/src/mac_file.rs#L82) checks size, truncation, magic, version and a constant-time MAC before parsing the vault ID or decrypting; the manifest tests pin the MAC to [storage-formats.md:316](../../design/storage-formats.md#L316) and reject every bit flip, a public-key-only forgery and another vault's file.
- **Preservation/confirmed — Record substitution is caught before decryption.** [load.rs:101](../../crates/iron-vault-store/src/vault/load.rs#L101) reads the digest-named file, compares the full BLAKE2b-256 digest, and reports `Substituted` without handing a mismatched file to `age`; tests cover a digest mismatch, another record ID, another name and a re-sealed copy of the same record.
- **Preservation/confirmed — Crash safety and partial-restore detection are exhaustively tested.** The record file is written before the manifest commit and the superseded file removed after it; every fault and power-cut point is exercised in [write_tests.rs](../../crates/iron-vault-store/src/vault/write_tests.rs), and the state-generation pair check is exercised by [restore_tests.rs](../../crates/iron-vault-store/src/vault/restore_tests.rs).

## Remediation

[Detailed remediation guide](store-01-vault-manifest-records-remediation.md)
