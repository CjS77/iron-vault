# `iron-vault-store` — crate report

- Crate: `iron-vault-store`
- Review units: S1–S7
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`crate synthesizer`)

## 1. Crate role and bounded-context boundary

`iron-vault-store` is the durable-state bounded context of Iron Vault. It owns the vault aggregate (vault identity, manifest and encrypted records with their codecs), the MAC'd-file frame and control-file formats, the capability-locked state and config directories, approval payloads, envelopes, state and verification, the six-step durable approval transaction, approver enrollment and software/TPM signer integration, recipients and operational/recovery identity, initialization and reset, and the migration bundle's export and import. Its outputs are durable files and validated values; secrets stay sealed, redacted and zeroized.

The boundary is direct: policy never opens store files; the binary orchestrates lifecycle, prompts, the serving snapshot and the admission pause, and consumes store types and typed errors. The store owns the encryption, encoding and durable-write model and imports no other context's storage format. Two boundary limits are visible in the reports. The store cannot enforce the service's admission pause, which belongs to the binary's serving snapshot, so `AdmissionPaused` is only a marker. Directory-fsync support is a platform capability, and the durable helper, not each caller, is where the pre-change versus post-change outcome distinction belongs. Inside the boundary the authority chain's durable half is sound: an approval is reserved durably before signing, committed before publishing, and its `(version, digest)` pair is verified on read-back.

## 2. Module scores

| Unit | Report | DDD | Fit | Parsimony | DRY | Perf/Sec | Docs | Design | Overall |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| S1 Vault, manifest and records | [store-01](store-01-vault-manifest-records.md) | 5 | 4 | 5 | 5 | 4 | 4 | 4 | 4.4 |
| S2 Durable I/O, config dir, state files and locks | [store-02](store-02-durable-config-locks.md) | 5 | 4 | 5 | 4 | 4 | 4 | 4 | 4.3 |
| S3 Approval state, envelope, encoding and verification | [store-03](store-03-approval-state-verify.md) | 5 | 4 | 5 | 5 | 5 | 4 | 4 | 4.6 |
| S4 Approval transaction and signers | [store-04](store-04-approval-transaction-signers.md) | 5 | 4 | 4 | 4 | 4 | 4 | 4 | 4.1 |
| S5 Identity, passphrases, recipients and recovery | [store-05](store-05-identity-recipients-recovery.md) | 4 | 4 | 5 | 4 | 4 | 4 | 5 | 4.3 |
| S6 Initialization, init and reset | [store-06](store-06-initialization-reset.md) | 5 | 4 | 5 | 4 | 4 | 4 | 4 | 4.3 |
| S7 Migration, export and import | [store-07](store-07-migration-export-import.md) | 5 | 5 | 4 | 4 | 5 | 4 | 5 | 4.6 |

Module overalls are the means of each report's seven axes, as published there: S1 `31/7 = 4.43`, S2 `30/7 = 4.29`, S3 `32/7 = 4.57`, S4 `29/7 = 4.14`, S5 `30/7 = 4.29`, S6 `30/7 = 4.29`, S7 `32/7 = 4.57`.

## 3. Crate aggregate

Per-axis means across the seven units:

| Axis | S1 | S2 | S3 | S4 | S5 | S6 | S7 | Sum | Mean |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| DDD architecture | 5 | 5 | 5 | 5 | 4 | 5 | 5 | 34 | **4.86** |
| Fit for purpose | 4 | 4 | 4 | 4 | 4 | 4 | 5 | 29 | **4.14** |
| Parsimony | 5 | 5 | 5 | 4 | 5 | 5 | 4 | 33 | **4.71** |
| DRY | 5 | 4 | 5 | 4 | 4 | 4 | 4 | 30 | **4.29** |
| Performance/security | 4 | 4 | 5 | 4 | 4 | 4 | 5 | 30 | **4.29** |
| Documentation | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 28 | **4.00** |
| Design intent | 4 | 4 | 4 | 4 | 5 | 4 | 5 | 30 | **4.29** |

Mean overall, computed both ways and agreeing:

```text
mean of axis means  = (4.86 + 4.14 + 4.71 + 4.29 + 4.29 + 4.00 + 4.29) / 7
                    = 30.58 / 7 = 4.368  -> 4.37
mean of module sums = (31/7 + 30/7 + 32/7 + 29/7 + 30/7 + 30/7 + 32/7) / 7
                    = (214/7) / 7 = 214/49 = 4.367  -> 4.37
```

**Crate overall: 4.37/5 (4.4 to one decimal).** No unit scored below 4 on any axis; DDD and Parsimony are the strengths, while Documentation is a uniform 4.00 and the only axis with no 5.

## 4. Cross-module findings

Each finding ends with the action taken in epic EP-51. A commit is the last commit of that ticket on `main`, and the ticket's other commits come just before it.

Ranked by consequence and deduplicated across the seven reports; module-local evidence, smallest fixes and acceptance checks are in the linked guides.

1. **Medium/confirmed — Reset is refused when `manifest.age` is structurally unreadable.** Reset's confirmation reads the whole manifest through the bounded state-file read and requires a valid MAC-file header, so a truncated, oversized or bad-magic manifest becomes `Unreadable`/`reset-failed` instead of the design's path confirmation ([reset.rs](../../crates/iron-vault-store/src/reset.rs#L84-L88), [durable.rs](../../crates/iron-vault-store/src/durable.rs#L157-L170), [mac_file.rs](../../crates/iron-vault-store/src/mac_file.rs#L106-L124), [service_context/reset.rs](../../crates/iron-vault/src/service_context/reset.rs#L276-L297)). This blocks the last-resort recovery exactly when the vault is damaged, and [reset.md](../../design/reset.md#L1-L30) offers no fallback for an unreadable ID. Spans S1's manifest frame, S2's bounded read and S6's reset consumer. See the [S1](store-01-vault-manifest-records-remediation.md), [S2](store-02-durable-config-locks-remediation.md) and [S6](store-06-initialization-reset-remediation.md) guides.

   **Action:** Fixed (K-487 `d141ce19`).

2. **Low/confirmed (cross-cutting) — A platform without directory fsync reports an uncertain commit though nothing was written.** `durable_replace` fails its capability check before creating a temp or renaming anything ([durable.rs](../../crates/iron-vault-store/src/durable.rs#L218), [durable.rs](../../crates/iron-vault-store/src/durable.rs#L260)), but the record writer maps every `SyncDir` failure to `CommitUncertain` ([write.rs](../../crates/iron-vault-store/src/vault/write.rs#L396)) and approval state maps it to `WriteUncertain` and marks state unsettled ([state.rs](../../crates/iron-vault-store/src/approval/state.rs#L661)). The operator is told to treat a harmless pre-change refusal as a possible half-commit; Linux v0 is unaffected. Spans S1, S2, S3 and the S4 settle path. See the [S1](store-01-vault-manifest-records-remediation.md), [S2](store-02-durable-config-locks-remediation.md) and [S3](store-03-approval-state-verify-remediation.md) guides.

   **Action:** Fixed: the non-Unix paths are gone, and Linux always has directory fsync (K-445 `3d6b51a7`).

3. **Low/likely — Enrollment writes the key file before refusing a duplicate approver ID.** `approver-<id>.age` or `.tpm` is durable-replaced ([approver_change.rs](../../crates/iron-vault-store/src/approval/approver_change.rs#L262), [tpm.rs](../../crates/iron-vault-store/src/approval/approver_change/tpm.rs#L106)) before `enroll_approver` refuses an existing ID ([state.rs](../../crates/iron-vault-store/src/approval/state.rs#L469)). A repeated ID would overwrite a pinned approver's key, while [approval-signers.md](../../design/approval-signers.md#L224) assumes the name is new. A v4 UUID collision is negligible, but the write-before-check ordering is the defect and a future signer or store-level caller can reach it. Spans S4's enrollment and S3's state. See the [S4 guide](store-04-approval-transaction-signers-remediation.md).

   **Action:** Won't Fix.

4. **Low/confirmed — The admission-pause bound is a marker, not a guarantee.** `AdmissionPaused` is an empty public trait and `PreparedApproval::commit` takes a reference it never uses ([transaction.rs](../../crates/iron-vault-store/src/approval/transaction.rs#L52), [transaction.rs](../../crates/iron-vault-store/src/approval/transaction.rs#L318)), so any type satisfies it, including the store's own tests. The one production implementation pauses before the commit ([serving_snapshot.rs](../../crates/iron-vault/src/serving_snapshot.rs#L553)), so the invariant holds by convention, but the store cannot enforce a boundary owned by the binary. Spans S4 and the serving snapshot. See the [S4 guide](store-04-approval-transaction-signers-remediation.md).

   **Action:** Fixed: the docs now call it a marker (K-499 `f604c854`).

5. **Low/confirmed — File-length bounds are enforced on read but not on write.** The record writer seals and names a record without checking `MAX_RECORD_FILE_LEN` ([write.rs:456](../../crates/iron-vault-store/src/vault/write.rs#L456)), while open reads under the 64 KiB limit ([load.rs:22](../../crates/iron-vault-store/src/vault/load.rs#L22), [load.rs:101](../../crates/iron-vault-store/src/vault/load.rs#L101)); a large origins set can commit a record the next open reports as `Unreadable`. Current admin callers cap inputs, so the service API cannot reach it today. The converse asymmetry is finding 1: reset refuses an over-long manifest. Spans S1's writer/loader and S6's reset. See the [S1](store-01-vault-manifest-records-remediation.md) and [S6](store-06-initialization-reset-remediation.md) guides.

   **Action:** Fixed (K-481 `c8d642cc`).

6. **Low/confirmed — Operational identity replacement writes before it can validate, then retires the old path.** `NewOperational` accepts any bytes as the envelope, and `write_envelope` only reads the same bytes back ([replace_operational.rs](../../crates/iron-vault-store/src/replace_operational.rs#L184), [replace_operational.rs](../../crates/iron-vault-store/src/replace_operational.rs#L245)); a malformed envelope is accepted before `retire` removes the old operational recipient ([replace_operational.rs](../../crates/iron-vault-store/src/replace_operational.rs#L255)), and an oversized one replaces `operational.age` before the bounded read-back refuses. Either way the passphrase path is dead until a recovery unlock; the pairing with the vault identity is documented, not enforced. See the [S5 guide](store-05-identity-recipients-recovery-remediation.md).

   **Action:** Won't Fix.

7. **Low/confirmed — Reset/init state transitions and ordering disagree with their design text.** Three instances of drift in state descriptions and ordering: a same-kind retry skips the documented step-1 rewrite of `init.unfinished` ([initialization.rs:661](../../crates/iron-vault-store/src/initialization.rs#L661), [initialization.rs:254](../../crates/iron-vault-store/src/initialization.rs#L254-L265), [vault-initialization.md:360](../../design/vault-initialization.md#L360)); the init/import docs claim every post-step-1 failure leaves Unfinished, while `FinishUncertain` and `ImportFinishUncertain` can leave Initialized ([init.rs:9](../../crates/iron-vault-store/src/init.rs#L9-L11), [initialization.rs:159](../../crates/iron-vault-store/src/initialization.rs#L159-L165), [initialization.rs:282](../../crates/iron-vault-store/src/initialization.rs#L282)); and the shared removal list removes `config.toml` before `config.toml.pending` ([store_owned.rs:57](../../crates/iron-vault-store/src/store_owned.rs#L57)), the reverse of [reset.md:277](../../design/reset.md#L277); [reset/tests.rs:158](../../crates/iron-vault-store/src/reset/tests.rs#L158) pins the code's order, so the design text and the code cannot both be right. No bad durable state is demonstrated under the fault model. Spans S2, S6 and S7. See the [S2](store-02-durable-config-locks-remediation.md), [S6](store-06-initialization-reset-remediation.md) and [S7](store-07-migration-export-import-remediation.md) guides.

   **Action:** Fixed (K-497 `7f373037`, K-500 `bebf4195`, K-498 `8b4a33bc`).

8. **Low/confirmed — The migration secret types are outside the secret-handling inventory and trait assertions.** `ExportPassphrase`, `ImportKeys`, `OpenedBundle` and `VerifiedBundle` are absent from [secret-handling.md](../../design/secret-handling.md#L4), and only `ExportPassphrase` has a secret-type assertion ([secret_types_tests.rs:33](../../crates/iron-vault-store/src/secret_types_tests.rs#L33)); the init leak scan also omits the vault identity ([init/tests.rs:289](../../crates/iron-vault-store/src/init/tests.rs#L289-L313)). The types behave correctly today, but a regression would not fail the inventory or leak tests. Spans S5's assertion pattern, S6's leak test and S7's new types. See the [S5](store-05-identity-recipients-recovery-remediation.md), [S6](store-06-initialization-reset-remediation.md) and [S7](store-07-migration-export-import-remediation.md) guides.

   **Action:** Fixed (K-501 `32fd8ed4`).

9. **Low/confirmed — Non-Unix support is claimed, but two tests do not compile there and the read fallback is untested.** The crate carries `cfg(not(unix))` durable and read paths, yet `owner_lock/tests.rs` and `reset/tests.rs` call `std::os::unix::fs::symlink` without `#[cfg(unix)]` ([owner_lock/tests.rs:29](../../crates/iron-vault-store/src/owner_lock/tests.rs#L29), [reset/tests.rs:350](../../crates/iron-vault-store/src/reset/tests.rs#L350-L367)). The non-Unix read path also follows a symlink swapped after the check ([store_fs.rs:144](../../crates/iron-vault-store/src/store_fs.rs#L144), [store_fs.rs:194](../../crates/iron-vault-store/src/store_fs.rs#L194)) and has no test. Spans S2 and S6. See the [S2](store-02-durable-config-locks-remediation.md) and [S6](store-06-initialization-reset-remediation.md) guides.

   **Action:** Fixed: the non-Unix paths and tests are gone (K-445 `3d6b51a7`).

Preservation: the crate's central invariants are well evidenced and must not regress — MAC and digest checks before decryption; digest-named record binding; capability types for locked writes; the type-state approval order with a durable reservation before any signature and read-back verification after publish; canonical encodings pinned by known-answer vectors; redacted, zeroized secret types; and fault/power-cut suites that cover every durable step. No authorization bypass, secret disclosure, path traversal or panic on hostile input was found in reviewed scope.

## 5. Assessment

`iron-vault-store` is the durable half of the security promise: it holds the vault identity, seals records and manifests, runs the approval transaction, and provides migration and recovery without exposing a credential. Across seven units the standard is consistent and, in places, exemplary. The storage discipline is written once — an exclusive `0600` temp file, file fsync, rename, directory fsync — with capability types making a write without the directory lock unrepresentable. Parsers are bounded before allocation; MACs and digests are checked before decryption or parsing; canonical encodings and known-answer vectors pin formats to `storage-formats.md`. The approval transaction's four type-state values make the six-step order structural, and its tests cut power at every durable step. The fault and power-loss suites are the crate's strongest asset: they prove old-or-new outcomes instead of asserting them.

The weaknesses are narrow and mostly at seams. One medium finding blocks last-resort reset when `manifest.age` is structurally unreadable — precisely a case the recovery design expects reset to cover. Several low findings share a write/read or store/service asymmetry: record writes are not capped at the read limit; a pre-rename directory-fsync refusal is reported as an uncertain commit; the admission-pause trait is a marker; a key file is written before the duplicate-ID check; an operational envelope is written before the retire. A latent Ed25519 key-validation gap in S3 denies usability but not authorization. Documentation is uniformly rated 4: precise in structure but prone to overstating failure outcomes or naming the wrong consumer. No authorization bypass, secret disclosure or path traversal was found, and the only panic path is an environmental random-source failure in key generation, not hostile input.

Highest-value remediation: give reset a documented, safe path for a structurally damaged manifest, confirming by path and a recorded vault ID where available, because that is the one defect that can strand an owner with no recovery route. Second, centralize fsync-uncertainty classification in the durable helper so every caller reports the same outcome.

## 6. Project context

Crate findings are folded into the [project report](01-project-report.md); per-finding evidence, smallest fixes, acceptance checks and preservation checks are in the seven module remediation guides linked above.
