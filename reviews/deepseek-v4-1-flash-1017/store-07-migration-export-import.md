# S7 — Migration, export and import

- Crate: `iron-vault-store`
- Review unit: `export_identity`, `export_snapshot`, `import`, `import_check` and `migration_bundle` (`bundle_header`, `decode` and its archive/gzip/order readers and tests, `encoder` and tests, `entry_name`, `ustar`)
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`module reviewer`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 5/5 | The bundle is a store-owned wire format with value objects (`BundleHeader`, `EntryName`, `DigestPrefix`) that are valid on construction, and `VerifiedBundle` gates the write order so no unverified file reaches the destination; no other context's storage model leaks in. |
| Fit for purpose | 5/5 | Every decoding rule, export check and import write step in the design is implemented; the tests cover each rule, each damage case, each write step and a failure at every filesystem call. |
| Parsimony | 4/5 | The hand-written codec avoids a tar dependency and earns its size, but `DecodedBundle` still derives `Clone` although nothing clones it, and a few error paths (`SnapshotError::Header`, the encoder's `Incomplete`/`OutOfOrder` in export) are unreachable from the production callers. |
| DRY | 4/5 | Digest checks, control-file verification and the ustar header are shared well, but the bundle-order transition table exists twice (`encoder.rs` and `decode/order.rs`), and the exported identity's header is parsed twice in one open. |
| Performance/security | 5/5 | Both compressed and inflated bytes are bounded by `MAX_BUNDLE_LEN`, entry sizes are checked from the header before allocation, no entry name can become a path, no production `unwrap`/`expect`/`panic!` exists, and the passphrase and vault identity types stay redacted and uncloned. The only resource hazard found is test-only (S7-05). |
| Documentation | 4/5 | Module and design documentation is otherwise precise, but the ustar comment names the wrong longest name, `import_check` names the wrong write-order step, the import module overstates what a step-10 failure leaves, and the secret-handling inventory omits the four new secret-bearing types. |
| Design intent | 5/5 | The implementation follows `design/migration-bundle.md` and storage-formats closely: counters are copied byte for byte, the config is carried without its signature, record files are never decrypted, the exported identity is sealed at exactly `PASSPHRASE_WORK_FACTOR`, and the marker decides the import's commit point. |

**Module overall:** 4.6/5 (mean of the seven axes).

## Assessment

S7 covers the migration bundle format, the export snapshot, the import verification and the import write order. The strongest part is the decoder: it is written by hand rather than with a tar crate, accepts exactly the bytes the encoder writes, checks each rule at the earliest point, bounds both compressed and inflated bytes, refuses every link, directory, device, pax/GNU header, absolute or `..` name, non-zero padding and trailing byte, and allocates only per-entry buffers. The export side is a clean two-pass snapshot: check before any prompt, then re-read under the same lock, seal the identity at the fixed work factor, and stream records one at a time without decrypting them. The import side verifies every file against the vault identity before writing, keeps the source counters byte for byte, and has an excellent fault-injection suite that fails each filesystem call and proves the next import recovers. No functional or security defect was found. The weaknesses are documentation drift (a wrong step number and two over-broad claims), an incomplete secret-handling inventory for the new types, duplicated order rules between encoder and decoder, and production-work-factor scrypt in unit tests that are not serialized.

## Key findings

- **Low/confirmed — The ustar comment names the wrong longest entry name.** It says the longest name is an approver's 49 bytes ([ustar.rs](../../crates/iron-vault-store/src/migration_bundle/ustar.rs#L64)), but a record name is 64 bytes, as the entry-name test pins ([entry_name.rs](../../crates/iron-vault-store/src/migration_bundle/entry_name.rs#L180)). No behaviour changes.
- **Low/confirmed — `import_check` names the wrong write-order step.** Its module diagram calls the read-back step 8 ([import_check.rs](../../crates/iron-vault-store/src/import_check.rs#L11)), but `ImportStep::Check` is step 9 ([import.rs](../../crates/iron-vault-store/src/import.rs#L107)) and step 8 is the manifest write.
- **Low/confirmed — The import module doc overstates what a failure leaves.** It says a failure at any step after the first leaves a directory reading Unfinished ([import.rs](../../crates/iron-vault-store/src/import.rs#L24)); a failed directory fsync at step 10 leaves it reading Initialized now, as `finish_import` maps to `ImportFinishUncertain` ([initialization.rs](../../crates/iron-vault-store/src/initialization.rs#L282)) and the crash test asserts ([import/tests.rs](../../crates/iron-vault-store/src/import/tests.rs#L364)).
- **Low/confirmed — The secret-handling inventory and static assertions omit the migration types.** The document claims to list every secret-bearing type ([secret-handling.md](../../design/secret-handling.md#L4)), but `ExportPassphrase` ([export_identity.rs](../../crates/iron-vault-store/src/export_identity.rs#L40)), `ImportKeys` ([import.rs](../../crates/iron-vault-store/src/import.rs#L51)), `OpenedBundle` ([import_check.rs](../../crates/iron-vault-store/src/import_check.rs#L124)) and `VerifiedBundle` ([import_check.rs](../../crates/iron-vault-store/src/import_check.rs#L231)) are absent; only `ExportPassphrase` has a trait assertion ([secret_types_tests.rs](../../crates/iron-vault-store/src/secret_types_tests.rs#L33)). The types behave correctly today.
- **Low/likely — Production-work-factor scrypt runs in unsynchronised unit tests.** The `export_identity` tests seal at `PASSPHRASE_WORK_FACTOR` (2^18, 256 MiB) ([export_identity/tests.rs](../../crates/iron-vault-store/src/export_identity/tests.rs#L54)), while only the `export_snapshot` tests take the `SEALING` mutex ([export_snapshot/tests.rs](../../crates/iron-vault-store/src/export_snapshot/tests.rs#L28)); parallel threads can therefore hold several 256 MiB buffers at once.
- **Low/confirmed — The bundle-order rules are duplicated between encoder and decoder.** The same transitions are written separately in [encoder.rs](../../crates/iron-vault-store/src/migration_bundle/encoder.rs#L107) and [decode/order.rs](../../crates/iron-vault-store/src/migration_bundle/decode/order.rs#L48); a change to one side alone can make export write a bundle import refuses.

## Remediation

[Detailed remediation guide](store-07-migration-export-import-remediation.md)
