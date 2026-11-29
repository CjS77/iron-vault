# S7 — remediation guide

## Scope

The migration bundle format (`migration_bundle.rs`, `bundle_header.rs`, `entry_name.rs`, `ustar.rs`, `encoder.rs`, `decode.rs`, `decode/archive.rs`, `decode/gzip.rs`, `decode/order.rs` and their tests); the exported identity and bundled approver keys (`export_identity.rs`); the export snapshot (`export_snapshot.rs`); the bundle checks and verified bundle (`import_check.rs`); and the import write order (`import.rs`). The statements about these files in `design/migration-bundle.md`, `design/storage-formats.md`, `design/secret-handling.md` and the module docs are in scope where they describe a rule the code implements.

## Findings

### S7-01 — The ustar comment names the wrong longest entry name

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [ustar.rs](../../crates/iron-vault-store/src/migration_bundle/ustar.rs#L64), [entry_name.rs](../../crates/iron-vault-store/src/migration_bundle/entry_name.rs#L180), [entry_name.rs](../../crates/iron-vault-store/src/migration_bundle/entry_name.rs#L179)
- **What happens:** `ustar_header`'s doc says "the longest, an approver's, is 49", but `entry_name.rs` pins an approver name at 49 bytes and a record name at 64 bytes; `record-<36-byte UUID>-<16 hex>.age` is 64. The code itself is correct: `entry_header` is only called with `EntryName`, whose maximum is 64, and the name field holds 100.
- **Why it matters:** The comment is the only explanation of why the name field is written without a length check. A reader debugging a name-length concern is told the wrong bound, and a future change that adds a longer name family would trust a false safety argument.
- **Smallest fix:** Change the parenthetical to name a record, or drop it: "Every entry name is at most `NAME_LEN` bytes (the longest, a record's, is 64), so no name is ever cut here."
- **Acceptance check:** The comment agrees with `longest_names_fit_the_ustar_name_field`; no test change is needed.

### S7-02 — `import_check` names the wrong write-order step

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [import_check.rs](../../crates/iron-vault-store/src/import_check.rs#L11), [import.rs](../../crates/iron-vault-store/src/import.rs#L107), [migration-bundle.md](../../design/migration-bundle.md#L360)
- **What happens:** The module diagram ends with "step 8  the write order  files read back", but in the write order step 8 writes `manifest.age` and step 9 is the read-back (`ImportStep::Check`). `import.rs`'s own diagram correctly calls it step 9.
- **Why it matters:** These step numbers are the shared vocabulary between `import.rs`, `import_check.rs`, the audit `step` field and the design's crash table. A wrong number in the module a reader opens to understand verification makes it harder to place a failure.
- **Smallest fix:** Change `step 8` to `step 9` in the diagram (or say "write step 9, the check" without a number).
- **Acceptance check:** Inspection; the module diagram and `ImportStep::Check.number()` agree.

### S7-03 — The import module doc overstates what a failure leaves

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [import.rs](../../crates/iron-vault-store/src/import.rs#L24), [initialization.rs](../../crates/iron-vault-store/src/initialization.rs#L282), [initialization.rs](../../crates/iron-vault-store/src/initialization.rs#L304), [import/tests.rs](../../crates/iron-vault-store/src/import/tests.rs#L364)
- **What happens:** The module doc says "a failure at any step after the first leaves a directory that reads Unfinished, which the next `import` or `init` discards." Step 10 removes `import.unfinished` and then fsyncs the state directory; if that fsync fails, `finish_import` returns `InitStateError::ImportFinishUncertain`, the vault reads Initialized now (and may read Unfinished after power loss), and the next `import` ends `already-initialized`. The `ImportStep::Finish` and `ImportError::cause` docs state the uncertainty correctly; the module summary is the outlier.
- **Why it matters:** This is the sentence an operator or maintainer reads to decide whether a crashed import can simply be rerun. A failure at the commit point is exactly the case where rerunning is refused and the owner must unlock instead; the summary hides that.
- **Smallest fix:** Say "a failure at steps 2 to 9 leaves a directory that reads Unfinished, which the next `import` or `init` discards; a failure at step 10 is the uncertain commit point, reported as `ImportFinishUncertain`, and the vault reads Initialized until a power loss proves otherwise."
- **Acceptance check:** Inspection; `a_failed_directory_fsync_at_the_commit_point_names_step_10` still passes, and the corrected sentence matches the design's crash-table row 10.

### S7-04 — The secret-handling inventory and static assertions omit the migration types

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation (secret handling)
- **Evidence:** [secret-handling.md](../../design/secret-handling.md#L4), [secret-handling.md](../../design/secret-handling.md#L21), [export_identity.rs](../../crates/iron-vault-store/src/export_identity.rs#L40), [import.rs](../../crates/iron-vault-store/src/import.rs#L51), [import_check.rs](../../crates/iron-vault-store/src/import_check.rs#L124), [import_check.rs](../../crates/iron-vault-store/src/import_check.rs#L231), [secret_types_tests.rs](../../crates/iron-vault-store/src/secret_types_tests.rs#L33)
- **What happens:** `design/secret-handling.md` says it lists every secret-bearing type and that adding a type to the table means adding it to `secret_types_tests`. Four types added for migration are missing: `ExportPassphrase` (a `SecretString` passphrase), `ImportKeys` (the new operational and recovery `RecipientIdentity`s and the optional host unlock identity), and `OpenedBundle`/`VerifiedBundle` (each holds the decrypted `VaultIdentity`). Only `ExportPassphrase` has `assert_not_impl_any!`, and its `Debug` is tested in `export_identity/tests.rs`; `ImportKeys` has a hand-written fixed `Debug` but no trait assertion, and the bundle types have custom `Debug`s but no static assertion. The behaviour is correct today: all four have redacted or secret-free `Debug`, and none is `Clone`/`Copy`/`Display`/serialisable.
- **Why it matters:** The inventory is the audit trail for the service's secret-holding types. An omission means a later change that derives `Clone` or adds a `Display` to one of them will not fail a compile-time assertion, and a reader auditing what holds the vault identity or an export passphrase is told there is nothing there. The bundle types are short-lived, but they are precisely the types that carry the vault identity across the import prompts.
- **Smallest fix:** Add four rows to the Inventory table: `ExportPassphrase` (hold: the export passphrase; cleared by `SecretString`; Debug check `secret_types_tests`/`export_identity/tests`), `ImportKeys` (holds the operational and recovery identities and the host unlock identity; cleared by `RecipientIdentity`; Debug check `import/tests` or a new fixed-string assertion), `OpenedBundle` and `VerifiedBundle` (hold the `VaultIdentity`; cleared by `VaultIdentity`; Debug check `import_check/tests`). Add three `assert_not_impl_any!` lines to `secret_types_tests.rs`, one each for `ImportKeys`, `OpenedBundle` and `VerifiedBundle`, with `Clone, Copy, Display, Serialize, Deserialize<'static>`; extend `an_exported_bundle_verifies_to_the_source_vault` to search the actual `fixture.identity.secret_text()` in `format!("{verified:?}")` rather than only the `AGE-SECRET-KEY` prefix.
- **Acceptance check:** `secret_types_tests` compiles with the new assertions and the `Debug` marker checks pass; the design table names all four types, and removing a redaction from `ImportKeys::fmt` or adding `Clone` to `VerifiedBundle` makes a test or build fail.

### S7-05 — Production-work-factor scrypt runs in unsynchronised unit tests

- **Severity:** low
- **Confidence:** likely
- **Axis:** Performance/security (tests)
- **Evidence:** [export_identity.rs](../../crates/iron-vault-store/src/export_identity.rs#L65), [passphrase.rs](../../crates/iron-vault-store/src/passphrase.rs#L44), [export_identity/tests.rs](../../crates/iron-vault-store/src/export_identity/tests.rs#L54), [export_identity/tests.rs](../../crates/iron-vault-store/src/export_identity/tests.rs#L63), [export_identity/tests.rs](../../crates/iron-vault-store/src/export_identity/tests.rs#L72), [export_snapshot/tests.rs](../../crates/iron-vault-store/src/export_snapshot/tests.rs#L28)
- **What happens:** `seal_exported_identity` always seals at `PASSPHRASE_WORK_FACTOR` = 2^18 (256 MiB). `export_snapshot`'s tests knowingly serialize every stream through a `static SEALING: Mutex<()>`; `export_identity`'s three tests that call `seal_exported_identity` do not. Cargo runs unit tests in one binary with parallel threads by default, so those tests can hold up to three 256 MiB scrypt buffers at once (plus any `export_snapshot` stream that is running), on top of the test harness and other tests. On a 1–2 GiB CI runner this is a plausible out-of-memory failure, and it is timing-dependent.
- **Why it matters:** The module's own tests document the risk by serializing in one place; leaving the other calls unguarded makes the suite's memory use depend on thread scheduling and makes a local `cargo test` on a small machine unreliable. This is test-only: the production path must keep sealing at 2^18.
- **Smallest fix:** Move the `SEALING` mutex into a `pub(crate)` test helper (for example alongside `test_dir.rs`) and take it in every test that seals at the production factor, or seal at `TEST_WORK_FACTOR` in `export_identity`'s tests and keep one serialized test that proves `seal_exported_identity` uses 2^18. The latter keeps the compile-time constant covered without three production-cost runs.
- **Acceptance check:** Run the store unit tests with `--test-threads=8` under a 1 GiB memory cgroup (or with a counter in the sealing helper) and observe that at most one 2^18 scrypt buffer exists at a time; the suite passes.

### S7-06 — The bundle-order rules are duplicated between encoder and decoder

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [encoder.rs](../../crates/iron-vault-store/src/migration_bundle/encoder.rs#L107), [order.rs](../../crates/iron-vault-store/src/migration_bundle/decode/order.rs#L48), [migration_bundle.rs](../../crates/iron-vault-store/src/migration_bundle.rs#L21)
- **What happens:** `BundleEncoder::check_order` and `EntryOrder::check_follows` each spell out the same transition table: `BundleHeader` → `ExportedIdentity` → `Manifest` → `ApprovalState` → `Config` → approvers ascending → records ascending by record ID; the encoder additionally checks the approver count before the first record, and the decoder performs that check in `count`. The two copies agree today, and both are tested, but nothing makes them agree.
- **Why it matters:** The format's promise is that the decoder accepts exactly what the encoder writes. If the entry order changes in one copy (for example a new fixed entry, or records allowed before all approvers), the encoder can start writing bundles the decoder refuses, with the failure only found by an export/import integration test. That is a compatibility defect by construction rather than a design choice.
- **Smallest fix:** Move the transition table into one crate-private function in `migration_bundle` (for example `fn follows(last: Option<EntryName>, next: EntryName) -> bool`, with the count checks kept beside it), and call it from both `check_order` and `check_follows`. Keep the encoder's `last = BundleHeader` initialization as the only difference.
- **Acceptance check:** Existing encoder and decoder tests pass; add a table test in the shared module that every allowed pair from the design's entry table is `follows` and every other pair is not, plus a proptest that an encoded bundle decodes and every decoded bundle could be re-encoded to the same entries.

## Preservation checks

- **Strict decoder.** Keep refusing non-canonical headers, unknown or non-canonical names, links, directories, devices, FIFOs, pax/GNU headers, absolute or `..` names, non-zero padding, trailing archive bytes, a second gzip member, gzip flags, bad CRC-32 and bad ISIZE; the `decode` unit tests and `import_refuses_unsafe_bundles` cover these ([decode/tests/archive_rules.rs](../../crates/iron-vault-store/src/migration_bundle/decode/tests/archive_rules.rs), [decode/tests/gzip_rules.rs](../../crates/iron-vault-store/src/migration_bundle/decode/tests/gzip_rules.rs)).
- **Bounded decompression.** Both the compressed byte count and the inflated byte count stay bounded by `MAX_BUNDLE_LEN`, and each entry's size is checked from its header before the body is allocated ([gzip.rs](../../crates/iron-vault-store/src/migration_bundle/decode/gzip.rs#L57), [archive.rs](../../crates/iron-vault-store/src/migration_bundle/decode/archive.rs#L92)). Do not replace this with an unbounded reader.
- **No path from an entry name to the filesystem.** Keep parsing names to `EntryName` and formatting write names from the parsed IDs ([entry_name.rs](../../crates/iron-vault-store/src/migration_bundle/entry_name.rs#L58), [import.rs](../../crates/iron-vault-store/src/import.rs#L384)).
- **Header is unauthenticated; only MAC'd files are trusted.** Keep the header counts and vault ID bound to the manifest, the approval state and the actual entry names before writing ([import_check.rs](../../crates/iron-vault-store/src/import_check.rs#L330)).
- **Export read-only and one record at a time.** Keep the step-3 check and the step-10 re-read, the per-record digest check before its bytes are encoded, no record decryption, no temp files and the sink-failure discard ([export_snapshot.rs](../../crates/iron-vault-store/src/export_snapshot.rs#L218), [export_snapshot.rs](../../crates/iron-vault-store/src/export_snapshot.rs#L247)).
- **Import crash safety.** Keep the marker first and last, every write durable, records before approver keys before approval before config before identity/inventory before operational before manifest, the step-9 read-back and the failed-fsync uncertainty, all proved by the per-call fault injection ([import.rs](../../crates/iron-vault-store/src/import.rs#L323), [import/tests.rs](../../crates/iron-vault-store/src/import/tests.rs#L399)).
- **Counters copied, not rebuilt.** Keep `approval.age` and `manifest.age` byte for byte, and the config without `config.toml.sig`, so the destination's first approval is above the source's highest reserved version ([import.rs](../../crates/iron-vault-store/src/import.rs#L369)).
- **Secrets remain redacted.** Keep `ExportPassphrase` without `Clone`/`Display`/serde, `ImportKeys` and the bundle types with non-secret `Debug`, and the exported identity sealed at exactly `PASSPHRASE_WORK_FACTOR` with every other factor refused before scrypt ([export_identity.rs](../../crates/iron-vault-store/src/export_identity.rs#L65)).

## Cross-references

- **A14** (config check, vault change and migration authorization): the store's `stream_export_snapshot` assumes the service consumed the authorization before the call; the authorization exchange and its replay/expiry rules are reviewed there.
- **A8/A9** (service context and lifecycle commands): the service-wide lock, import slot, bundle transfer deadlines, `lock` cancellation and progress notices live there; the store's `ImportProgress` and `SnapshotError::Transfer` are their contract.
- **A6** (CLI commands): the CLI's bundle path handling and the `<bundle>.config.toml` copy that uses `BundleDecoder::entry` are reviewed there.
- **S6** (initialization and reset): `begin_import`/`finish_import`, the Unfinished state, the discard order and `ImportFinishUncertain` are implemented there.
- **S2** (durable I/O) and **S1/S3** (manifest and approval state): the digest, generation and MAC primitives this unit reuses are reviewed there.
- No prior global finding is changed by this unit; the `design/implementation-specification.md` licence wording and the crate-inventory wording are outside its scope.
