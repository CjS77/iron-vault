# A8 — remediation guide

## Scope

`crates/iron-vault/src/service_context.rs` and its `serving.rs`, `approval.rs`, `owner_lock.rs`, `presence.rs`, `tpm_helper.rs`, `tpm_signer.rs` and `tests.rs`. Behaviour covered: service-wide and context locks, state transitions, admission pause and snapshot installation, vault identity lifetime, unlock/lock/stop, the detached config check, owner-lock file, TPM helper deadline and error mapping, owner presence/signing, secret zeroization, docs and tests.

## Findings

### A8-01 — A detached check or approval can serve a snapshot after the context is dropped

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [service_context.rs](../../crates/iron-vault/src/service_context.rs#L328), [service_context.rs](../../crates/iron-vault/src/service_context.rs#L1080), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L364), [known_issues.md](../../design/known_issues.md#L5), [secret-handling.md](../../design/secret-handling.md#L74)
- **What happens:** `Drop for ServiceContext` withdraws the holder's epoch, but a config check or approval runs in a spawned task that owns its own `Arc<Inner>` and the `Settler`. If the last `Arc<ServiceContext>` drops while the task runs, `enter_ready` still calls `serve_writing_through`, which installs a new snapshot and an `AccountWriter` holding the vault identity. The writer and the identity remain until the request listeners' task is next polled, so they outlive the service and keep the state/config directory locks with them.
- **Why it matters:** This breaks the secret-handling rule that the `VaultWriter` and vault identity never outlive the service, and it can keep the state directory locked against a later service in a test or a future embedding. `design/known_issues.md` already records the window.
- **Smallest fix:** Give the context a liveness token that `Drop` (and `stop`) sets, for example an `Arc<AtomicBool>` or a `CancellationToken` distinct from the holder's epoch, clone it into `Settler`, and have `enter_ready` refuse to call `serve`/`serve_writing_through` when the token is dead. The orphaned task should then drop the snapshot and identity and leave the holder refusing. A `Weak<Inner>` alone is insufficient because the task itself holds the `OwnedMutexGuard`.
- **Acceptance check:** Add a test that gates the config check (the existing `GatedFs` harness works), drops the last `Arc<ServiceContext>`, releases the gate, and asserts that the holder never serves, the `identity_probe` weak reference expires, and a second service can acquire the same state directory. `service_context_linux.rs` already has `identity_probe` patterns to copy.

### A8-02 — Approval and presence paths do blocking I/O on the single-threaded service runtime

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [serve.rs](../../crates/iron-vault/src/serve.rs#L75), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L157), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L163), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L208), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L411), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L433), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L437), [presence.rs](../../crates/iron-vault/src/service_context/presence.rs#L284), [service_context.rs](../../crates/iron-vault/src/service_context.rs#L1071)
- **What happens:** The service runs on a `new_current_thread` runtime. `review_approval`, called directly from the admin handler, performs `open_vault` (decrypting every credential record), `PendingConfig::write` (a durable replace with fsyncs), `activate_config` and `upstream.clients` (which may read pinned CA/TLS files) on the runtime thread. The spawned approval task then performs `pending.reserve`, `reserved.sign`, `prepared.commit` (durable replace and directory fsyncs) and the publish renames synchronously, and `enter_ready` switches the log destination and rebuilds listeners, loading TLS keys, on the same thread. `askable_approvers` also reads each TPM key blob synchronously. Scrypt and the config check are correctly on the blocking pool, but these adjacent steps are not.
- **Why it matters:** On a single-threaded runtime there is no other worker to poll requests, timers, signals or other admin connections while any of these calls block. During the admission pause the holder refuses `checking`, but the thread that must answer those `503`s is the thread doing the fsyncs, so the design promise that a request arriving during the pause gets `503 checking` at once is delayed; before the pause, a large vault open or a slow disk stalls proxying entirely. A contended disk can turn a config approval into a multi-second outage.
- **Smallest fix:** Move each synchronous store/vault/listener step into `tokio::task::spawn_blocking`. For step 1, run the vault open, pending write, activation, upstream-client build and account section in one blocking closure (or one per independent step) and return the summary pieces. For the transaction, restructure `PreparedApproval` so the blocking closure owns the `ApprovalState` and returns it, and run reserve/sign, commit and publish as blocking tasks; build `ApprovalStorage` inside the closure from cloned lock/fs/identity `Arc`s. The async task should keep only the state transitions and the admission guard. `block_in_place` is not an option on the current-thread runtime.
- **Acceptance check:** With a gated or deliberately slow `StoreFs` blocking `durable_replace`, an in-flight request on a provisional listener must still receive its `503` within a short bound while the approval is blocked, and `ping`/`status` must still be polled; the approval must settle when the gate opens. Repeat for the listener rebuild path (a TLS listener whose file read is gated).

### A8-03 — The TPM helper's 30-second deadline is per socket read, not per request

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [tpm_helper.rs](../../crates/iron-vault/src/service_context/tpm_helper.rs#L110), [tpm_helper.rs](../../crates/iron-vault/src/service_context/tpm_helper.rs#L112), [frame.rs](../../crates/iron-vault-tpm-protocol/src/frame.rs#L18), [tpm-approval-signer.md](../../design/tpm-approval-signer.md#L104)
- **What happens:** `ask` sets `SO_RCVTIMEO`/`SO_SNDTIMEO` once, then `write_all` and `read_frame`. `read_frame` performs a four-byte `read_exact` followed by a body `read_exact`; each successful `read` resets the socket timeout. A helper that sends part of the prefix or body and then one byte every few seconds can keep the call alive well past 30 seconds. The same call runs on the blocking pool while the approval holds the service-wide lock.
- **Why it matters:** The design says the service waits at most 30 seconds; the implementation bounds only a silent peer. A wedged or misbehaving helper can hold the approval and the service-wide lock much longer, delaying `lock` and every other command that queues behind it.
- **Smallest fix:** Enforce an absolute deadline for the whole exchange. Wrap the stream in a `Read`/`Write` adapter that computes `deadline - Instant::now()` and sets the socket timeout to the remainder before each call, returning a timeout error when the budget is exhausted; alternatively poll the descriptor with `libc::poll` against the deadline. Keep the 30-second constant and map an expired budget to `HelperError::Failed { status: TpmStatus::Unreachable, .. }`.
- **Acceptance check:** A stand-in helper that sends a valid length prefix and then one body byte per second must make `sign_message` fail at about 30 seconds, not later; a silent helper still fails at about 30 seconds; the wrong-PIN, lockout and malformed mappings are unchanged.

### A8-04 — The module doc says every non-Ready listener set comes from the unverified config

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [service_context.rs](../../crates/iron-vault/src/service_context.rs#L30), [service_context.rs](../../crates/iron-vault/src/service_context.rs#L631), [service_context.rs](../../crates/iron-vault/src/service_context.rs#L1071), [serving.rs](../../crates/iron-vault/src/service_context/serving.rs#L99), [states.md](../../book/src/reference/states.md#L118)
- **What happens:** The module doc says "Outside Ready the request listeners come from the unverified `config.toml`". The code opens the provisional set from the unverified file only in `start`; `enter_ready` is the only rebuild from the verified config; `lock`/`withdraw` and a failed reload leave the approved listener set in place, still answering `503`. A failed approval can publish a new `config.toml` and then fail its check without reaching `enter_ready`, so the listeners are then the previous verified set, neither the unverified file nor the newly published one. The book's "published `config.toml`" wording ([states.md](../../book/src/reference/states.md#L118)) and the glossary's Locked row are likewise only approximations.
- **Why it matters:** An owner or maintainer may expect a tampered or newly published `config.toml` to be re-read on `lock` or a failed check, when in fact the listener set is only rebuilt by `enter_ready`. The three documents give three different impressions of which file is in force.
- **Smallest fix:** State the precise rule in the module doc: the listener set is the last one `Serving` opened, the provisional set before the first Ready and the last verified set after it; it is not re-read on `lock` or on a failed check, and only `enter_ready` rebuilds it. If the book and glossary rows are owned by another unit, align them in the same change.
- **Acceptance check:** Doc review against `Serving`'s lifecycle and the failed-approval path; the existing `a_listener_the_signed_config_lacks_is_closed_on_entering_ready` test still covers the rebuild; optionally add a test that a listener added to `config.toml` after Ready is not opened by `lock` or by a failed approval.

### A8-05 — The settle doc says entering Checking withdraws the served snapshot

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [service_context.rs](../../crates/iron-vault/src/service_context.rs#L970), [serving_snapshot.rs](../../crates/iron-vault/src/serving_snapshot.rs#L483), [config-approval.md](../../design/config-approval.md#L473)
- **What happens:** `Settler::check_and_settle` says "Entering Checking withdraws any served snapshot, so the context drops what it kept of that vault with it." The code calls `apply`, which stores `refuse(Checking)`; `SnapshotHolder::refuse` returns an empty `Withdrawn` for `Checking` and keeps the snapshot, by design: requests admitted before the pause finish on it. The context drops only its own `OpenVault` (approval state, standings and record IDs).
- **Why it matters:** The admission pause is a security-relevant invariant. A future change based on this sentence could withdraw the old snapshot at pause start, aborting requests the design says must finish on the old policy, or could assume the old snapshot is gone and skip the drain/report logic that protects secrets.
- **Smallest fix:** Change the sentence to say entering Checking stops admitting new requests but keeps the served snapshot for requests already admitted; the context drops its own approval state and credential report. Keep the admission-pause explanation in [config-approval.md](../../design/config-approval.md#L473) as the normative wording.
- **Acceptance check:** The existing admission-pause test (`an_approval_aborted_after_its_commit_still_settles_in_ready_on_the_new_version`) still passes, and the doc states the same rule as `SnapshotHolder::refuse`.

### A8-06 — The approval design still describes the old TPM signing order

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [config-approval.md](../../design/config-approval.md#L162), [tpm-approval-signer.md](../../design/tpm-approval-signer.md#L373), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L20), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L274), [presence.rs](../../crates/iron-vault/src/service_context/presence.rs#L237)
- **What happens:** `config-approval.md` says a TPM signer "authorizes inside step 3 instead, so its failed PIN does consume one" version. `tpm-approval-signer.md` and the code do the opposite: `open_signer` proves a fresh presence payload before `commit` reserves anything, and a wrong PIN returns `ApprovalEnd::PinDenied`/`LockedOut` with "nothing was reserved". The code also documents this same order in `approval.rs:20`.
- **Why it matters:** Two normative design documents disagree. An implementer following `config-approval.md` would move the TPM authorization to step 3, spend a version on a wrong PIN, and contradict the TPM design's prompt-and-proof flow and its "no version on a wrong PIN" guarantee.
- **Smallest fix:** Update the paragraph in `config-approval.md` to say every signer, TPM included, is authenticated in step 2; a TPM approval PIN proves itself with a fresh presence payload and a wrong PIN ends the approval before reservation; only a signing failure at step 3 consumes the reserved version. `cross-cutting`.
- **Acceptance check:** No design sentence says a TPM signer authorizes in step 3 or that a failed PIN consumes a version; cross-check `approval-signers.md` and `tpm-approval-signer.md` for the same wording.

## Preservation checks

- **Lock order:** every path that takes both locks takes the service-wide lock before the context mutex, and requests take neither. Preserve the order in [service_context.rs](../../crates/iron-vault/src/service_context.rs#L552), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L155), [host_unlock.rs](../../crates/iron-vault/src/service_context/host_unlock.rs#L142) and [recovery_unlock.rs](../../crates/iron-vault/src/service_context/recovery_unlock.rs#L170); `stop`, `status`, `state` and `listener_names` take only the context mutex.
- **Admission pause:** from Ready, `ApprovalCommitting` stores `checking` before the commit; from Unavailable(`PolicyInvalid`) no store happens; a failed check withdraws the old snapshot and a pass replaces it. The tests in `credentials/config_approve.rs` and the `refuse(Checking)`/`pause()` code in [serving_snapshot.rs](../../crates/iron-vault/src/serving_snapshot.rs#L483) must not regress.
- **Fail-closed settle:** `SettleGuard::drop` must keep moving a still-Checking service to `Unavailable(RecoveryNeeded)` and must keep logging `config.check-failed` through `CheckFailure::interrupted` ([service_context.rs](../../crates/iron-vault/src/service_context.rs#L904), [config_check.rs](../../crates/iron-vault/src/config_check.rs#L283)).
- **Lock-request cancellation:** `LockRequest::announce`/`Drop` and `lock_requested` must keep cancelling only approvals and vault changes at a prompt, and a dropped `lock` future must drop its count.
- **Owner-lock file:** write before withdrawal, a failed write still locks and reports `persisted: false`, removal after a successful identity open, and `owner_lock_present` failing closed ([owner_lock.rs](../../crates/iron-vault/src/service_context/owner_lock.rs#L24)).
- **TPM status and secrets:** keep the `DEADLINE` at 30 seconds, the `TpmStatus`/`DenialKind` audit labels, the fresh-nonce presence proof, the pinned-key verification, and the zeroizing `TpmApprovalPin`/`TpmAuthValue` types with redacted `Debug` ([tpm_helper.rs](../../crates/iron-vault/src/service_context/tpm_helper.rs#L33), [tpm_signer.rs](../../crates/iron-vault/src/service_context/tpm_signer.rs#L37)).
- **Identity lifetime:** normal `lock` and `stop` must still clear the identity once the drain/connections finish; the tests at `service_context_linux.rs:1312`, `:1392` and `:1617` and the `identity_probe`/`attempt_limiter` hooks must stay meaningful. Any fix for A8-01 must not weaken the `LockOutcome::IdentityHeld` and `Held` reporting.
- **Test seams:** `with_handoff_path`, `with_tpm_socket`, `with_unseal_failure_owner`, `with_clock`, `identity_probe`, `attempt_limiter`, `pending_migration` and `advance_check_generation` stay behind `cfg(any(test, feature = "test-support"))`; `test-support` remains a dev-dependency-only feature and the package check must keep refusing a release build that enables it.

## Cross-references

- A9 (service context lifecycle and change commands) shares the lock order, `withdraw`, the approval transaction and the blocking-store concern; a fix for A8-02 should cover `vault_change` and `reset` paths too.
- A10 (service state, serving, listeners and request server) owns the `refuse(Checking)`/`pause()` semantics behind A8-05 and the listener rebuild behind A8-02/A8-04.
- A7 (audit) owns the `config.check-failed`/`config.reload-failed` events referenced by the settle guard.
- T2 (`iron-vault-tpm-signer`) and the TPM protocol crate own the framing and status side of A8-03; the service-side deadline adapter belongs here.
- Global: the coordinator re-validates [known_issues.md](../../design/known_issues.md#L5); A8-01 is its local evidence. A8-06 is a design-doc conflict for the config-approval owner.
