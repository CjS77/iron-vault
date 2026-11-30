# Service-state remediation guide

Reviewed baseline: `9c32432cc1203f02f510502f6be3305126d62264` (2026-11-30). `git diff --stat 05a89b29..HEAD -- crates/iron-vault design book/src` is empty. Findings retained from the earlier reads therefore still apply. Static review; no tests/builds run.

## S1 — Add releases serialization before its detached write ends

**High severity, high confidence; confirmed code defect, cancellation-dependent.** In `service_context/vault_change.rs`, `add_credential` keeps borrowed service-wide and context guards in its caller future. `write_on_blocking_pool` moves only storage, identity and record data to `spawn_blocking`. Dropping that future releases both guards while its blocking write continues. A subsequent writer can operate on the same vault concurrently, violating the single-writer assumption and risking lost manifest updates or temporary-file collisions. The completion audit and in-memory credential listing also disappear with the caller. This is an API cancellation defect; ordinary socket disconnect reachability requires tracing the admin dispatcher and is not assumed.

Minimal repair: follow `add_account`/`VaultChangePlan::commit`: move owned guards into a service-owned task that writes, logs the outcome and updates the credential listing before releasing them. A blocking task must keep the serialization guard until its file operations end. Do not add a second mutex or duplicate store transactions.

Validation: gate the write before manifest replacement, abort its calling future, attempt a second add/reset/reload, then release the gate. The second operation must stay busy/wait as specified; both successful records must survive reopening and the first outcome must be audited exactly once.

## S2 — Approver changes lose settlement when their caller is cancelled

**Medium severity, high confidence; confirmed code/documentation defect.** `service_context/approver_change.rs` claims in its module documentation that the in-memory approval state is replaced even when the caller is dropped mid-write. Its blocking task returns the guard and updated state, but `keep_approval` and enrollment/removal events execute in the awaiting caller. Cancellation drops that result and never settles memory or logs the outcome. The disk transaction remains serialized, but `list_approvers` remains stale and subsequent read-back can refuse the disk/memory mismatch. The design explicitly requires matching approval state and committed-change events (`design/approval-signers.md`, Reading the approval state back and Audit events).

Minimal repair: a service-owned settlement task must retain the guard through write, state replacement and event emission. Preserve read-back integrity checks; do not weaken them to accept arbitrary disk differences. Validation: cancel enrollment and removal at a gated approval write, release the write, verify current listing, next command success and exactly one outcome event without restarting.

## S3 — Recipient/recovery audit emission depends on the waiting caller

**Medium severity, high confidence; confirmed audit defect under future cancellation.** Recipient add/remove and inventory recovery run persistence in owned blocking tasks but emit completion/recovery events after awaiting them. `check_recovery` similarly records the proof before emitting its event in the caller. A cancelled caller can leave successful persistent work without its required audit event. Existing serialized writes are valuable and should remain.

Minimal repair: emit write outcome events in the task that owns the operation, or in an uncancelled settlement task. Cover successful and failed outcomes without duplicate events. Validation: gate each committing/check-record operation, cancel the caller, release the gate and assert durable state plus one corresponding event. Normative references: recipient Audit events, recovery-check logging, and product specification §18.

## S4 — Token validity is checked using time from before a completion write

**Medium severity, high confidence; confirmed fit/design defect.** `token_slots/rotation.rs::rotate` receives `now` before awaiting the completion retry and calls `state.valid(now)` afterwards. A token valid before a slow durable write but expired after it can be published. First-refresh completion also returns the token acquired before its awaited write; non-rotating `store` can do the same on an unexpected refresh-token write. The explicit rotating-refresh design says an expired held-back token must trigger an ordinary refresh after successful persistence.

Minimal repair: sample the monotonic clock after awaited persistence/provider operations and check token validity at publication. Persist the new refresh token regardless; never retry the retired token. Respect retry spacing and return token-unavailable if a usable token cannot be obtained. Validation: a paused-clock writer advances beyond expiry during completion, for both first completion and retry; assert no expired token is returned and the durable new refresh token is retained.

## S5 — Known detached-settler lifetime issue

**Low severity in current deployment, high confidence; pre-existing documented issue.** `design/known_issues.md` already describes a detached config check re-installing a writer after the last service context drops. Context Drop refuses the holder, but the settler retains its own references and can call `enter_ready` later. Current production exits with the context; the meaningful scope is tests or future embedding. This is not a new discovery or evidence of a backdoor.

Minimal repair: make terminal shutdown/closure and publication atomic under the holder's synchronization, or keep a lifecycle owner alive through settlement. A separate check-then-publish flag is insufficient if Drop can race between them. Validation: gate the check, drop the calling future and last context, finish the check, and verify no snapshot/writer reappears and identity/directory locks release.

## Preservation

Preserve pure state transitions, explicit unavailable reasons, secret-owning wrappers, snapshot withdrawal epochs, deterministic BTree ordering, single-flight refresh, and durable marker/completion writes. No functional remediation is requested for files linked only here. Existing tests should continue asserting observable outcomes rather than implementation structure.
