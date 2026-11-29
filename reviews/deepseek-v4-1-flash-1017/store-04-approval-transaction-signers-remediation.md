# S4 — remediation guide

## Scope

The six-step approval transaction and its crash states (`approval/transaction.rs`, `approval/transaction/tests.rs`); the approver-change commit points, key files, read-back, orphan sweep and TPM enrollment (`approval/approver_change.rs`, `approval/approver_change/tests.rs`, `approval/approver_change/tpm.rs`); the signer trait and the software signer's sealing and opening (`approval/signer.rs`, `approval/software_signer.rs`, `approval/software_signer/tests.rs`). Normative sources are `design/config-approval.md` (the transaction, publish, recovery and audit events), `design/approval-signers.md` (approver changes, reading the state back, key files), `design/tpm-approval-signer.md` (enrollment and the helper) and specification §12.

## Findings

### S4-01 — The admission-pause "proof" is a nominal marker

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent (cross-cutting with A9/A10)
- **Evidence:** [transaction.rs:52](../../crates/iron-vault-store/src/approval/transaction.rs#L52), [transaction.rs:318](../../crates/iron-vault-store/src/approval/transaction.rs#L318), [transaction/tests.rs:36](../../crates/iron-vault-store/src/approval/transaction/tests.rs#L36), [serving_snapshot.rs:553](../../crates/iron-vault/src/serving_snapshot.rs#L553)
- **What happens:** `AdmissionPaused` is an empty public trait, and `PreparedApproval::commit` takes `&impl AdmissionPaused` but never reads it. Any type can implement the trait: the store's own transaction tests do with `Paused`, and the store's init and reset tests do the same. The only production implementation, `AdmissionPause`, is correct: `SnapshotHolder::pause` stores *refuse checking* before the transaction commits, and the service also moves Ready to Checking first (`service_context/approval.rs`).
- **Why it matters:** The trait doc says the reference "takes proof that admission is paused, so a commit cannot run unless the caller holds the pause". That is false as a type guarantee. A future caller can satisfy the bound without pausing and break "never admit new requests under the previous policy after that commit". The invariant is currently upheld by the service's single implementation and its tests, not by the store's type.
- **Smallest fix:** State the limitation in the trait and `commit` docs: the bound is a review aid, the service's `AdmissionPause` is the only permitted implementation, and adding another needs the snapshot-holder review. Optionally make the stronger change: make `ApprovalState::commit` and `ApprovalState::reserve` `pub(crate)` (with a `test-support` seam for the service's config-check test that commits directly) so `PreparedApproval::commit` is the only external commit path.
- **Acceptance check:** Inspection: `rg 'impl .*AdmissionPaused'` lists only `serving_snapshot.rs` and test stand-ins, and the docs state that the trait is not a proof. If the `pub(crate)` change is taken, the workspace still builds and the snapshot-holder pause tests and the service's approval tests pass.

### S4-02 — The enrollment pre-check omits the manifest pair check its commit performs

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose (cross-cutting with S3)
- **Evidence:** [approver_change.rs:272](../../crates/iron-vault-store/src/approval/approver_change.rs#L272), [approver_change.rs:256](../../crates/iron-vault-store/src/approval/approver_change.rs#L256), [state.rs:564](../../crates/iron-vault-store/src/approval/state.rs#L564), [state.rs:542](../../crates/iron-vault-store/src/approval/state.rs#L542)
- **What happens:** `refuse_before_any_file`, called by both enrollment paths, checks the approver count and calls `ApprovalState::ensure_disk_matches`. That function reads `approval.age` with `ApprovalState::read` (which does not read the manifest) and compares it with memory. The commit that follows, `ApprovalState::write`, reads the manifest and runs `check_control_generations`, so it refuses a partial restore, a missing manifest, a damaged manifest or a manifest for another vault. An older `approval.age` restored beside a newer manifest therefore passes the pre-check; the new key file is written; only then does `enroll_approver` refuse. The design's step 3 read-back (`read_back_approval_state`, which uses `ApprovalState::load` and does run the manifest check) catches this first, and the service calls it, so production leaves no orphan; the store's own contract is the part that is wrong.
- **Why it matters:** The `refuse_before_any_file` doc says it makes "the refusals the approval state write would make after it, so they leave no orphan". A direct store caller, or a future command that forgets the read-back, can leave an encrypted orphan key file and an audit step that blames the key file rather than the manifest pair. The design permits at most an orphan on a pre-commit failure, so this is a contract and observability defect, not a data-loss one.
- **Smallest fix:** Make the pre-check use `ApprovalState::load(lock, fs, identity, state.vault_id())` and require the result to equal the settled in-memory state (or add a crate-private `ensure_manifest_pair` that runs `read_vault_manifest` plus `check_control_generations`), and call it from `refuse_before_any_file`. A stronger structural fix is to have `enroll_software_approver`, `enroll_tpm_approver` and `remove_approver` take the `&ReadBack` the caller already holds, as `remove_orphan_key_files` does, so the read-back cannot be skipped.
- **Acceptance check:** A test plants an older `approval.age` beside a newer manifest, as the existing partial-restore fixture does, and calls the enrollment; it fails with the partial-restore error and the `FaultFs` trace contains no `CreatePrivate`, write, rename or directory fsync for `approver-<id>.age` or `approver-<id>.tpm`. With the `ReadBack` variant, the same test compiles only if the caller passes the read-back.

### S4-03 — A repeated approver ID can overwrite a pinned approver's key file

- **Severity:** low
- **Confidence:** likely
- **Axis:** Design intent
- **Evidence:** [approver_change.rs:258](../../crates/iron-vault-store/src/approval/approver_change.rs#L258), [approver_change.rs:262](../../crates/iron-vault-store/src/approval/approver_change.rs#L262), [state.rs:469](../../crates/iron-vault-store/src/approval/state.rs#L469), [tpm.rs:106](../../crates/iron-vault-store/src/approval/approver_change/tpm.rs#L106), [approval-signers.md:224](../../design/approval-signers.md#L224)
- **What happens:** Both enrollment paths generate a v4 UUID, build the approver, and write the key file with `durable_replace` (temporary file, rename over the destination) before they call `enroll_approver`. `enroll_approver` then refuses a duplicate approver ID or public key. Nothing checks the generated ID against the pinned set before the write. The design justifies the order with "The name is new, so nothing is overwritten", which is an assumption about the random source, not a checked property.
- **Why it matters:** If the generated ID equals a pinned approver's, the pinned approver's key file is replaced by a key sealed under a different passphrase, and the enrollment then fails. The design promises that a pinned software approver always has a key file that opens; a vault whose only approver is the victim can no longer approve anything. A UUID v4 collision is negligible with a sound operating-system random source and the state directory is service-owned, so this is a hardening issue rather than a reachable attack; a future non-random ID source, a test seam or a compromised RNG would make it reachable.
- **Smallest fix:** After generating the ID and before any write, refuse if `state.approver(id).is_some()` with the existing duplicate-ID error (both enrollment paths); alternatively make the enrollment's key-file write create-new rather than replace. The check costs one lookup and makes the design's no-overwrite claim true.
- **Acceptance check:** With an injected fixed ID (a `#[cfg(test)]` or `test-support` seam), enroll a second approver whose ID equals the pinned approver's; the call fails before any key-file call appears in the trace, and the pinned approver's key-file bytes are unchanged.

### S4-04 — TPM helper key failures are attributed to the `key_file` step

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [approver_change.rs:168](../../crates/iron-vault-store/src/approval/approver_change.rs#L168), [tpm.rs:99](../../crates/iron-vault-store/src/approval/approver_change/tpm.rs#L99), [approver_change.rs:192](../../crates/iron-vault-store/src/approval/approver_change.rs#L192), [approval-signers.md:510](../../design/approval-signers.md#L510), [tpm-approval-signer.md:347](../../design/tpm-approval-signer.md#L347)
- **What happens:** `ApproverChangeError::ApproverInvalid` maps to `ApproverChangeStep::KeyFile`. In `enroll_tpm_approver` the variant is produced from `ApproverPublicKey::new(created.public_key)` and `PinnedApprover::new`. An off-curve or malformed public point returned by the helper therefore logs `step=key_file, error_kind=approver_invalid` and the service's `failed()` maps it to `vault-write-failed`, not to `approver-kind-unavailable` (44). The design's step vocabulary reserves `tpm_helper` for the helper's create and read-back signature.
- **Why it matters:** The failure is a helper malfunction, and the owner is pointed at the state directory instead of the TPM helper; the error code does not name the helper status as the design's 44 contract does. The store's key-file work has not even started at this point.
- **Smallest fix:** In `enroll_tpm_approver`, map the public-key failure to `ApproverChangeError::TpmHelper(TpmHelperFailure::new(format!("returned an unusable public key: {error}")))` so the step is `tpm_helper`; leave the label failure (`PinnedApprover::new`) as `ApproverInvalid`, or give it a future distinct step.
- **Acceptance check:** A `FakeHelper` whose `create` returns bytes that are not a P-256 SEC1 point makes `enroll_tpm_approver` fail with `ApproverChangeStep::TpmHelper`, and the service's `failed()` returns `ApproverRefusal::KindUnavailable` (admin code 44).

### S4-05 — Two module docs name the wrong consumers

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [approver_change.rs:4](../../crates/iron-vault-store/src/approval/approver_change.rs#L4), [init.rs:459](../../crates/iron-vault-store/src/init.rs#L459), [init.rs:333](../../crates/iron-vault-store/src/init.rs#L333), [transaction.rs:5](../../crates/iron-vault-store/src/approval/transaction.rs#L5), [init.rs:507](../../crates/iron-vault-store/src/init.rs#L507)
- **What happens:** The approver-change module doc says "The service runs these for `init`, `approver add` and `approver remove`", but `init` seals and writes its first approver's key with `write_signer_key`/`seal_signer_key_at` and creates the approval state with `Vault::create_approval_state` (which calls `ApprovalState::create`); it never calls `ApproverChanges`. The transaction module doc says "The service's `config approve` handler drives it", but `init` also runs `PendingConfig::write(...).prepare(...).commit(...)`.
- **Why it matters:** A reader looking for init's key-file and approval-state order is sent to a module that does not implement it, and the one-rule claim is true only of the file format, not the code path. The behaviour is safe; the maps are wrong.
- **Smallest fix:** Change the approver-change sentence to name `approver add` and `approver remove` only, and say init mirrors the order in `init.rs`; change the transaction sentence to "The service's `config approve` handler and `init` drive it."
- **Acceptance check:** Inspection of both module headers; a grep for `ApproverChanges` under `src/init.rs` stays empty.

### S4-06 — The presence nonce error carries the enrollment check's wording

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation (shared error type)
- **Evidence:** [approver_change.rs:114](../../crates/iron-vault-store/src/approval/approver_change.rs#L114), [tpm.rs:162](../../crates/iron-vault-store/src/approval/approver_change/tpm.rs#L162), [presence.rs:257](../../crates/iron-vault/src/service_context/presence.rs#L257)
- **What happens:** `presence_message` serves both the enrollment read-back check and owner presence, and returns `KeyCheckError::Randomness` when the operating-system random source fails. Its display text is "the check's presence payload could not be made: no random bytes". Owner presence for `replace`, `rm` and `recipient` commands calls the same helper and stringifies the error into `PresenceRefusal::Unavailable`, so the owner can be told an enrollment "check" failed during a `replace`.
- **Why it matters:** The message names the wrong operation in a rare failure, and an approver-change error type leaks into the presence API, which is a small API/DRY wart. The security behaviour is unaffected.
- **Smallest fix:** Give the randomness failure a neutral message ("the operating system's random source failed; no presence payload was made") or return a dedicated presence error type; keep the enrollment path wrapping it as `KeyCheckError::Randomness`.
- **Acceptance check:** A unit test asserts `KeyCheckError::Randomness.to_string()` no longer mentions a "check", and inspection shows the presence caller no longer exposes key-check wording.

## Preservation checks

- The six steps stay order-only: each value (`PendingConfig`, `ReservedApproval`, `PreparedApproval`, `CommittedApproval`) is consumed by the next, and [tests.rs:293](../../crates/iron-vault-store/src/approval/transaction/tests.rs#L293) pins the six renames, the directory fsync between steps and the absence of a pending-file read.
- A version returned by `PendingConfig::reserve` is durable before any signature: `ApprovalState::reserve` writes before returning, a failed signer consumes the version and stages nothing ([tests.rs:479](../../crates/iron-vault-store/src/approval/transaction/tests.rs#L479)), an exhausted counter fails before signing ([tests.rs:513](../../crates/iron-vault-store/src/approval/transaction/tests.rs#L513)), and a power cut after every call leaves the previous committed pair or C's files where recovery rows 1-4 find them ([tests.rs:374](../../crates/iron-vault-store/src/approval/transaction/tests.rs#L374)).
- An uncertain commit is settled with a second durable state write before publish; a commit that cannot be settled reports `CommitUncertain`, leaves the pending and staged files, and makes the in-memory state refuse further writes ([transaction.rs:423](../../crates/iron-vault-store/src/approval/transaction.rs#L423), [tests.rs:435](../../crates/iron-vault-store/src/approval/transaction/tests.rs#L435)).
- The published pair is read back and verified as the committed approval before activation, and what is signed is step 1's buffer rather than a re-read file ([transaction.rs:332](../../crates/iron-vault-store/src/approval/transaction.rs#L332), [tests.rs:531](../../crates/iron-vault-store/src/approval/transaction/tests.rs#L531)).
- Software keys are sealed at `PASSPHRASE_WORK_FACTOR` in exactly one scrypt stanza, the passphrase/key/signer types are non-`Clone`, hide their contents in `Debug`, and clear on drop; wrong passphrases, truncations, high work factors and swapped keys are refused before signing ([software_signer.rs:165](../../crates/iron-vault-store/src/approval/software_signer.rs#L165), [software_signer/tests.rs:151](../../crates/iron-vault-store/src/approval/software_signer/tests.rs#L151), [software_signer/tests.rs:182](../../crates/iron-vault-store/src/approval/software_signer/tests.rs#L182)).
- Approver changes have one commit point: enrollment writes and opens the key before pinning, removal unpins before deleting the key, an uncertain commit reports `MayHaveCommitted::Unknown`, the read-back adopts only a manifest-valid on-disk state, and the orphan sweep takes only the `ReadBack` state ([approver_change.rs:226](../../crates/iron-vault-store/src/approval/approver_change.rs#L226), [approver_change.rs:319](../../crates/iron-vault-store/src/approval/approver_change.rs#L319), [approver_change.rs:337](../../crates/iron-vault-store/src/approval/approver_change.rs#L337)).
- TPM blobs are bounded at 4096 bytes, decoded with the expected approver ID, and the approver is pinned only after the helper signs a fresh presence payload from the read-back blob and the signature verifies against the create's key ([tpm.rs:89](../../crates/iron-vault-store/src/approval/approver_change/tpm.rs#L89), [tpm.rs:154](../../crates/iron-vault-store/src/approval/approver_change/tpm.rs#L154)).

## Cross-references

- S3 (approval state) owns `ApprovalState::reserve`, `commit`, `settle_commit` and `ensure_disk_matches`; the S4-02 fix changes that crate-private check, and S3's partial-restore tests are the fixture to reuse.
- S2 (durable I/O and config directory) implements `write_pending`, `write_staged`, `publish`, `remove_pending_and_staged` and the stale-temp sweep that the transaction's crash states rely on.
- A4/A9 own the service's pause guard, the service-wide lock, the admin error-code mapping and the audit emission; `service_context/approval.rs` calls the synchronous transaction writes inline in async tasks, whereas approver changes use `spawn_blocking` — a cross-cutting blocking-on-the-runtime risk for A9 to weigh, not a store defect.
- T1/T2 own `TpmKeyBlob`, the helper protocol and the helper's statuses; IT4 owns the end-to-end signer and TPM approver tests.
- Global finding: `Cargo.lock` carries `getrandom` 0.2.17 and 0.4.3. This unit uses 0.4.3 only (software key seeds, UUIDs, presence nonces); the 0.2.17 copy comes from `rand_core 0.6.4` and `ring`, not from these files.
