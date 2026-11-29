# A9 — remediation guide

## Scope

`crates/iron-vault/src/service_context/{account_writer,approver_change,approver_list,approver_order,export,forget_machine,host_unlock,import,init,log_destination,migration,recipient_add,recipient_remove,recipients,recovery,recovery_unlock,reminder,reset,unlock,vault_change}.rs` and `vault_change/{account,grant,plan}.rs`: the service-wide lock and context-mutex ordering, state transitions, crash/rollback points, in-memory versus on-disk vault state, migration-session lifetime, abandoned-grant handoff, host-unlock handoff, reset/init/import/export ordering, audit emission, and blocking work in an async context.

## Findings

### A9-01 — `add`'s blocking write does not own the service-wide lock or the context guard

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [vault_change.rs:142](../../crates/iron-vault/src/service_context/vault_change.rs#L142), [vault_change.rs:168](../../crates/iron-vault/src/service_context/vault_change.rs#L168), [vault_change.rs:176](../../crates/iron-vault/src/service_context/vault_change.rs#L176), [admin/server.rs:222](../../crates/iron-vault/src/admin/server.rs#L222)
- **What happens:** `add_credential` takes a borrowed `MutexGuard` with `service_wide.try_lock()` and a borrowed context-mutex guard with `inner.lock().await`, then awaits a `spawn_blocking` task that receives only `locks`, `setup`, the identity, and the record. If the caller's future is dropped before the task ends (the admin connection is aborted by `abort_all`, a test aborts the future, or a panic unwinds the caller), both guards drop while the vault write and its directory fsync continue. The in-memory `show_healthy` update at lines 152-159 is skipped. Every other writer hands owned guards to the blocking task: [account_writer.rs:58](../../crates/iron-vault/src/service_context/account_writer.rs#L58), [init.rs:146](../../crates/iron-vault/src/service_context/init.rs#L146), [plan.rs:266](../../crates/iron-vault/src/service_context/vault_change/plan.rs#L266), [import.rs:90](../../crates/iron-vault/src/service_context/import.rs#L90), [recovery.rs:87](../../crates/iron-vault/src/service_context/recovery.rs#L87).
- **Why it matters:** Once the guards are released, another admin command can take both and run a second store writer while `add`'s write is still in flight; the store has no cross-thread writer mutex, so one manifest update can lose the other. Even without a second writer, `status`/`list` can say the record is absent after it was durably added, or the write can continue after `stop`.
- **Smallest fix:** change `try_lock()` to `try_lock_owned()` and `inner.lock().await` to `inner.lock_owned().await`, move both guards into the `spawn_blocking` closure (as `init` and `import` do) along with the identity, return them with `Written`, and call `show_healthy` only while still holding them; a caller drop then leaves the lock held until the write ends, and the in-memory update can run in the task or not at all. Do not introduce a second lock; reuse the existing owned-guard pattern.
- **Acceptance check:** add a test using a gated `StoreFs` that blocks `add`'s write, aborts the caller, then asserts `plan_vault_change`/`remove_credential` returns `Busy` until the gate is released, and that after release `list()` contains the new record. `crates/iron-vault/tests/vault_change_linux.rs` already uses `GatedFs` for the analogous `plan` abort test at line 297 and is the right place.

### A9-02 — Interrupted approver changes and recipient removals emit no `*.change-failed` record

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [approver_change.rs:185](../../crates/iron-vault/src/service_context/approver_change.rs#L185), [approver_change.rs:310](../../crates/iron-vault/src/service_context/approver_change.rs#L310), [approver_change.rs:352](../../crates/iron-vault/src/service_context/approver_change.rs#L352), [recipient_remove.rs:220](../../crates/iron-vault/src/service_context/recipient_remove.rs#L220), [recipient_add.rs:185](../../crates/iron-vault/src/service_context/recipient_add.rs#L185), [audit-logging.md:768](../../design/audit-logging.md#L768), [audit-logging.md:782](../../design/audit-logging.md#L782)
- **What happens:** A `JoinError` from the blocking task is mapped to `ApproverRefusal::Failed { committed: Unknown, ... }` (read-back, enroll, remove) or `RemovalRefusal::Failed { committed: Unknown, ... }`, but no `approver.change-failed` or `recipient.change-failed` event is emitted. `recipient_add` handles the same case correctly by logging `ChangeFailure::WriteFailed { step: None, error_kind: "task_ended", committed: Unknown }` before returning `Interrupted`. The catalogue says these events cover a change that failed with `committed` no/unknown/yes.
- **Why it matters:** If the task panicked or was cancelled after the commit point, the audit log has only `admin.command`; the owner cannot tell from the log that an approver or recipient change may have landed and must be reconciled with `approver list`/`recipient list`.
- **Smallest fix:** in each `JoinError` arm, emit the corresponding `ChangeFailed`/`ChangeFailure` record with `step: None` (or the known step), `error_kind: ErrorKindLabel::fixed("task_ended")`, and `committed: Unknown`, following `recipient_add`. For `read_back`, use the read-back step and say the change may have been a completed approval/orphan sweep, not "nothing was changed".
- **Acceptance check:** a unit test that makes the blocking closure panic (test-only `StoreFs` or injected task) and asserts the emitted `approver.change-failed`/`recipient.change-failed` record carries `task_ended` and `committed=unknown`; or a logging test around the four arms.

### A9-03 — Approver changes do not refresh the in-memory approval state when the caller is dropped

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation / Fit for purpose
- **Evidence:** [approver_change.rs:24](../../crates/iron-vault/src/service_context/approver_change.rs#L24), [approver_change.rs:310](../../crates/iron-vault/src/service_context/approver_change.rs#L310), [approver_change.rs:352](../../crates/iron-vault/src/service_context/approver_change.rs#L352), [approver_change.rs:185](../../crates/iron-vault/src/service_context/approver_change.rs#L185)
- **What happens:** The module doc says the blocking task "hands both back, so the in-memory approval state is replaced under the lock even when the caller's future is dropped mid-write." The task does return `(service_wide, approval, result)`, but the value is consumed only by `keep_approval` after `task.await`; if the caller future was dropped, no receiver exists and `inner.open.approval` remains what it was. The same applies to `read_back`, which may have completed a committed staged approval on disk. The lock itself is held to the task's end, so the isolation property is intact; only the memory/disk agreement is lost.
- **Why it matters:** `approver list` reads `inner.open.approval`, so after a cancelled enrollment/removal it can disagree with `approval.age` until the next approver command reads back or a config check reopens the vault. In the shipped shutdown path this is harmless, but the documented invariant is false and a test/direct caller can observe it.
- **Smallest fix:** either (a) correct the module documentation to "the lock guard is held to the task's end; the in-memory state is refreshed only when the caller is still awaiting", or (b) give the task an `Arc<Mutex<Inner>>` and a bounded way to update `open.approval` under it before returning if the service is still in the recorded state and generation. Option (a) is the smallest, and the current lifetime makes option (b) unnecessary for v0.
- **Acceptance check:** if (a), the doc no longer claims the in-memory update survives a dropped caller; if (b), abort an approver enrollment mid-write with a gated `StoreFs` and assert `approver list` (after the gate releases) shows the new approver.

### A9-04 — Migration authorization methods do not require the `MigrationSession`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation / Design intent
- **Evidence:** [migration.rs:21](../../crates/iron-vault/src/service_context/migration.rs#L21), [migration.rs:93](../../crates/iron-vault/src/service_context/migration.rs#L93), [migration.rs:143](../../crates/iron-vault/src/service_context/migration.rs#L143), [migration.rs:195](../../crates/iron-vault/src/service_context/migration.rs#L195), [admin/migration_authorization.rs:110](../../crates/iron-vault/src/admin/migration_authorization.rs#L110)
- **What happens:** The module and design say the caller holds the service-wide lock from step 2 to the response and "the type enforces it", because the admin helper takes a `MigrationSession`. But `ServiceContext::issue_migration_challenge`, `authorize_migration`, `migration_methods`, `vault_passphrase_method` and `retire_migration_challenge` are `pub` and take only `&self`. A library or test caller can issue challenge A, take it (emptying the slot), then issue and authorize challenge B while A's scrypt check is still running; the attempt limiter's "one exchange at a time" rationale is then not enforced by the types. The binary's admin exchange is correct.
- **Why it matters:** The design's attempt-limit guarantee depends on exactly one exchange at a time; leaving public methods that bypass the session makes that guarantee a convention rather than an invariant, and the module doc is inaccurate.
- **Smallest fix:** make the methods that touch the pending slot or the attempt limiter take `&MigrationSession<'_, F>` (or make them `pub(crate)` and keep only the session-facing API), so `begin_migration` remains the sole constructor of the right to issue/authorize. `retire_migration_challenge` and `migration_methods` can take the session too; the admin helper already has it.
- **Acceptance check:** `cargo doc`/`cargo check` plus a compile-fail test or a review that no public path can call `issue_migration_challenge`/`authorize_migration` without a session; at minimum, the doc no longer claims the type enforces it.

### A9-05 — Synchronous store and host reads on the async runtime in plan paths

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [plan.rs:136](../../crates/iron-vault/src/service_context/vault_change/plan.rs#L136), [deployment.rs:245](../../crates/iron-vault/src/deployment.rs#L245), [presence.rs:280](../../crates/iron-vault/src/service_context/presence.rs#L280), [approver_change.rs:162](../../crates/iron-vault/src/service_context/approver_change.rs#L162), [migration.rs:155](../../crates/iron-vault/src/service_context/migration.rs#L155), [recipient_remove.rs:105](../../crates/iron-vault/src/service_context/recipient_remove.rs#L105)
- **What happens:** `plan_vault_change` calls `PasswdSource::directory()`, which opens and parses the passwd file, directly in an async function while holding both locks. Each `askable_approvers` call (approver plans, migration methods, recipient removal, vault change plans, approval review) calls `can_ask`, which calls `read_tpm_key_blob` and `Path::exists` synchronously for every TPM approver, on a tokio worker thread. The files are small, but every other store read in this unit is on `spawn_blocking`.
- **Why it matters:** On a loaded runtime these reads can delay unrelated tasks and block the context mutex for the duration; with a slow filesystem or many TPM approvers the delay grows. It also establishes an inconsistent rule for future readers: some store reads are async-safe, others are not.
- **Smallest fix:** read the passwd file and the TPM key-blob availability once inside a `spawn_blocking` before building the plan/method lists, then pass the results into the pure `askable_approvers` decision. For `forget_machine`'s recovery record, the same batching applies (see A9-06).
- **Acceptance check:** a test-only `StoreFs`/passwd source that blocks on read: a runtime-thread guard/`tokio::time::timeout` test showing the plan does not stall a concurrently running timer, or an inspection that the only call sites are inside `Blocking` closures.

### A9-06 — `forget-machine` reads its facts in two separate lock epochs

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [forget_machine.rs:35](../../crates/iron-vault/src/service_context/forget_machine.rs#L35), [recipients.rs:69](../../crates/iron-vault/src/service_context/recipients.rs#L69), [design/forget-machine.md:43](../../design/forget-machine.md#L43)
- **What happens:** `check_forgotten` calls `recipient_inventory()`, which takes the service-wide lock, runs the inventory check and releases the lock before returning. It then calls `recovery_status()`, which reads `recovery.toml` without the service-wide lock. The design says the checks run "in this order, under the service-wide lock the inventory check takes (tried, so `busy` at once if it is taken)"; the recovery fact is therefore not read under the same lock and the two answers can come from different moments.
- **Why it matters:** `forget-machine` is advisory, but its output is used to decide that a machine's key is gone and that clearing its TPM is safe. A concurrent recovery check or recipient change between the two reads can make the printed warning and the "forgotten" verdict describe different states.
- **Smallest fix:** add a small context method that takes the service-wide guard once, runs the inventory check with it, and loads the recovery check record (the same `load` the reminder module uses) before releasing; have `check_forgotten` build both facts from that one snapshot. Keep the lock only for the two small reads, as `recovery check` does.
- **Acceptance check:** a test that interleaves a recovery-record write or a recipient change between the two current calls and asserts the old code can return a mixed snapshot; after the fix, assert both facts come from one locked read (for example by gating the second read and showing the first cannot be observed separately).

### A9-07 — `read_vault`'s "no vault write" claim is false for refresh writes

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [account.rs:157](../../crates/iron-vault/src/service_context/vault_change/account.rs#L157), [account.rs:175](../../crates/iron-vault/src/service_context/vault_change/account.rs#L175), [account_writer.rs:58](../../crates/iron-vault/src/service_context/account_writer.rs#L58)
- **What happens:** The doc says the context mutex is held across the login read "so no vault write commits halfway through it". Rotating-refresh writes go through `VaultWriter::update_in_place`, which takes the service-wide lock but not the context mutex, so a refresh can commit while `login_client`/`grant_client` is opening its private vault. The store's per-file atomic writes mean the login reads a coherent old or new record file, but the absolute exclusion claimed is not true; a refresh that removes the previous record file after the manifest commit can also make the read fail transiently.
- **Why it matters:** A future maintainer may rely on the claimed exclusion when changing login or the account writer; the doc should describe the actual one-moment, per-file atomicity and the possibility of a retryable read failure.
- **Smallest fix:** replace the sentence with "a vault change, approval or check cannot commit during the read; a rotating refresh takes only the service-wide lock, so the read sees a committed manifest and its files at one moment and may have to be retried if a record file is replaced just then." Do not add the service-wide lock to the read; that would put it behind approvals and invert the established lock order.
- **Acceptance check:** grep the claim is gone, or a test that a gated refresh commit during `login_client` either reads the old record or fails with a retryable `LoginClientRefusal`, never a corrupted record.

## Preservation checks

- **Migration session lifetime.** `begin_migration` owns the service-wide guard; `Drop` retires the pending challenge, and when the context mutex is contended the retire task owns the guard until the slot is empty ([migration.rs:354](../../crates/iron-vault/src/service_context/migration.rs#L354)). `consume` rechecks state and check generation, then binds the authorization to the vault ID and operation ([migration.rs:327](../../crates/iron-vault/src/service_context/migration.rs#L327)). Do not weaken these when fixing A9-04.
- **Export witness.** `start_export` only starts from `session.consume`'s `AuthorizedMigration`, and the blocking task holds the session's lock clone while streaming ([export.rs:94](../../crates/iron-vault/src/service_context/export.rs#L94)). Keep the witness in the task even though it is unused, so no bundle can start without a consumed authorization.
- **Reset write order.** `withdraw_for_reset` writes the owner-lock file before withdrawal and after the step-4 rechecks, then holds the service-wide lock through `discard`; `run_reset` releases the context mutex so `status` answers, clears the passphrase attempt limit only after a successful discard, and waits for the drain ([reset.rs:206](../../crates/iron-vault/src/service_context/reset.rs#L206), [reset.rs:182](../../crates/iron-vault/src/service_context/reset.rs#L182)). Preserve this ordering when touching A9-01's guard pattern.
- **Init/import guard ownership and audit.** Both block writes own the service-wide and context guards until the store returns, log the discard and the outcome in the task, and emit `TaskEnded` on a join error ([init.rs:146](../../crates/iron-vault/src/service_context/init.rs#L146), [import.rs:90](../../crates/iron-vault/src/service_context/import.rs#L90)). These are the model for A9-01.
- **Recovery unlock ordering.** The new passphrase is sealed and compared before `replace_operational_identity`; `finish` removes the owner lock, writes the record and clears both attempt counts only after the writes succeed ([recovery_unlock.rs:237](../../crates/iron-vault/src/service_context/recovery_unlock.rs#L237), [recovery_unlock.rs:401](../../crates/iron-vault/src/service_context/recovery_unlock.rs#L401)).
- **Recipient add's interrupted record.** `add_recipient` logs a `task_ended` `recipient.change-failed` with `committed: Unknown` and returns `Interrupted` ([recipient_add.rs:185](../../crates/iron-vault/src/service_context/recipient_add.rs#L185)); A9-02 extends this pattern, not replaces it.
- **Log-destination escapes.** `check_outside` canonicalises both the chosen directory and the reserved state/config directories before the lexical check, with tests for symlinked aliases and unresolved reserved directories ([log_destination.rs:89](../../crates/iron-vault/src/service_context/log_destination.rs#L89)). Keep the canonicalisation and the fail-closed `Unresolved` path.
- **Approver order.** `approver_order` is pure, puts the active signer first, orders the rest by enrolment time then approver ID, and has tests for each tie and for a removed signer ([approver_order.rs:17](../../crates/iron-vault/src/service_context/approver_order.rs#L17)).

## Cross-references

- A8 (service context core): `presence.rs` `can_ask`/`askable_approvers` is the source of A9-05's synchronous TPM reads, and `withdraw`/`SettleGuard`/`lock` are the lock and state machinery this unit relies on.
- A4 (admin approval, approver, recipient and lifecycle commands): the admin exchange holds the session correctly in `admin/migration_authorization.rs` and must keep doing so if A9-04 changes the session-required API.
- A6 (CLI commands): cancellation and prompt behaviour for reset/import/export are CLI-side; A9-01's abort path is reached through `admin/server.rs`'s `drain`/`abort_all`, not the CLI.
- IT2/IT3 (credential and lifecycle integration tests): `tests/vault_change_linux.rs` has the gated-abort pattern for `plan`; a matching `add` test is the acceptance check for A9-01, and `lifecycle/reset.rs`, `import_linux.rs` and `host_unlock_linux.rs` cover the preservation checks above.
- Global finding on duplicate rand/getrandom generations is unaffected by this unit; migration challenge nonces use `OsRng` (one generation) and recovery randomness is in the store.
