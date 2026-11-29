# IT3 — remediation guide

## Scope

`crates/iron-vault/tests/lifecycle/**` (admin socket lifecycle; `init`; `reset`; export; bundle transfer; import; migration authorization in the service context and over the admin socket; TPM-PIN migration authorization; whole-session directory fsync) and `crates/iron-vault/tests/host_unlock_linux.rs` (the Protected/Container host unlock, owner lock, failed unseal, host-unlock recipient retirement and reset interactions), with the shared helpers in `crates/iron-vault/tests/common/` and the store's `fault_fs` trace checker where they determine what these tests prove.

## Findings

### IT3-01 — The session-wide directory-fsync check accepts batched fsyncs

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [fault_fs.rs:410](../../crates/iron-vault-store/src/fault_fs.rs#L410), [session_dir_sync.rs:61](../../crates/iron-vault/tests/lifecycle/session_dir_sync.rs#L61), [session_dir_sync.rs:277](../../crates/iron-vault/tests/lifecycle/session_dir_sync.rs#L277), [iron-vault-specification.md:785](../../design/iron-vault-specification.md#L785), [migration-bundle.md:604](../../design/migration-bundle.md#L604), [v0-acceptance.md:186](../../design/v0-acceptance.md#L186)
- **What happens:** `assert_trace_properties` checks each `Rename`, `HardLink` and `RemoveFile` by searching the remainder of the *same step's* trace for a `SyncDir` of the parent. A writer that renames N files and performs one directory fsync at the end therefore passes, because every earlier rename has that sync later in the slice. `assert_trace_properties` is shared by the store's writer tests and this session test; the per-step slices in `Steps::checked` stop a later command from masking a missing sync but do not distinguish a per-rename fsync from a batched one.
- **Why it matters:** §13 requires the directory fsync after every durable replacement, and migration-bundle open question 5 explicitly rejected "rename every file, then fsync the directory once" for import. The v0 acceptance index cites this test as the whole-session evidence for that check, so a regression to batched fsyncs would leave the check green while the crash-durability contract weakened.
- **Smallest fix:** in `assert_trace_properties`, for each mutation of a directory require that the *first* later mutation of that same directory is preceded by a `SyncDir` of it (ignore intervening `WriteAll`/`SyncFile`/`Create`), not merely that some sync exists later in the slice. Add a `FaultFs` unit test with two renames followed by one sync that must fail, alongside the existing passing writers; then leave the session test unchanged. If S2 will not change the shared helper, implement the stricter predicate in `session_dir_sync` itself so the release check is not weaker than its claim.
- **Acceptance check:** a `FaultFs` trace `[Rename(a, d/x), Rename(b, d/y), SyncDir(d)]` is rejected by the property check, while every writer the repository actually has still passes `durable_faults` and `every_rename_and_unlink_in_a_whole_session_syncs_its_directory`.

### IT3-02 — Real-work-factor scrypt is not serialized across the lifecycle binary

- **Severity:** medium
- **Confidence:** likely
- **Axis:** Performance/security
- **Evidence:** [passphrase.rs:41](../../crates/iron-vault-store/src/passphrase.rs#L41), [export.rs:49](../../crates/iron-vault/tests/lifecycle/export.rs#L49), [migration.rs:7](../../crates/iron-vault/tests/lifecycle/migration.rs#L7), [init.rs:8](../../crates/iron-vault/tests/lifecycle/init.rs#L8), [reset.rs:129](../../crates/iron-vault/tests/lifecycle/reset.rs#L129), [migration_authorization.rs:85](../../crates/iron-vault/tests/lifecycle/migration_authorization.rs#L85), [migration_prompt.rs:211](../../crates/iron-vault/tests/lifecycle/migration_prompt.rs#L211), [ci.yml:30](../../.github/workflows/ci.yml#L30)
- **What happens:** every passphrase seal or open at `PASSPHRASE_WORK_FACTOR` allocates about 256 MiB. The export and import code recognizes this and holds a binary-local `ONE_AT_A_TIME` mutex while it seals; `init` tests, reset's `reset_then_init` path (reset followed by a full `init`), and the authorization/prompt/rejection passphrase attempts do not take that mutex. The lifecycle tests share one test binary and `cargo test --workspace` runs its test functions with the default parallel harness, so several 256 MiB scrypt operations can be live at once, alongside `host_unlock_linux`'s own real-work-factor unlocks (itself serialized by `TURN`).
- **Why it matters:** on a 4–8 GiB CI runner, a few concurrent `init`/authorization tests can consume gigabytes and either OOM the test process or cause timeouts, producing a non-deterministic failure that looks like a correctness problem. The existing comments ("one test at a time keeps the binary's memory bounded") show the intended bound; the guard is just not global.
- **Smallest fix:** move the turn into `common` (a `pub async fn scrypt_turn() -> MutexGuard<'static, ()>` over one static `tokio::sync::Mutex<()>`) and acquire it in every test that seals or opens a passphrase envelope: the `init` tests, `reset_then_init`, the `migration_authorization`/`migration_prompt` attempts, and the real-export tests in `migration_rejection`. Keep the existing export/import guard and have it call the same function; do not lower the work factor, because the tests intentionally pin the real one.
- **Acceptance check:** instrument the guard with a test-only atomic counter in `common` and assert that no two scrypt-holding turns overlap while the lifecycle suite runs, or run the suite with a low memory limit and enough parallel tests to have failed before the change; confirm the real work factor is unchanged.

### IT3-03 — `an_unlocked_vault_does_not_authorize_without_a_fresh_proof` can race the first export's cancellation

- **Severity:** low
- **Confidence:** likely
- **Axis:** Fit for purpose
- **Evidence:** [migration_rejection.rs:253](../../crates/iron-vault/tests/lifecycle/migration_rejection.rs#L253), [migration_rejection.rs:430](../../crates/iron-vault/tests/lifecycle/migration_rejection.rs#L430), [migration-authorization.md:271](../../design/migration-authorization.md#L271)
- **What happens:** the helper's `export()` returns as soon as it sees the `Export passphrase` prompt, dropping the `UnixStream` that the first export is waiting on. The test immediately starts a second export on a new connection. The first handler may still own the `MigrationSession` and the service-wide lock while it notices the closed prompt, so the second exchange can fail `begin_migration` and answer `busy` rather than reaching the vault-passphrase prompt and answering `migration-denied`.
- **Why it matters:** the test is the v0 evidence that an already-unlocked vault still needs a fresh proof; a scheduler-dependent `busy` makes it flake and can be mistaken for a service regression.
- **Smallest fix:** have `export()` return the stream (or a close handle) to the caller and, after the first `Exported::Authorized`, read it to EOF (the server closes the exchange on cancellation) before starting the second export. Alternatively, poll `begin_migration` availability or use a gate that proves the first handler has left its prompt before the second request is sent; do not simply retry on `busy`, which would hide a real lock leak.
- **Acceptance check:** the test passes repeatedly under `--test-threads` and a loaded host, and a temporary break that skips releasing the session makes it fail deterministically rather than only sometimes.

### IT3-04 — Timing-sensitive assertions in the admin and export tests

- **Severity:** low
- **Confidence:** likely
- **Axis:** Fit for purpose
- **Evidence:** [export.rs:491](../../crates/iron-vault/tests/lifecycle/export.rs#L491), [export.rs:517](../../crates/iron-vault/tests/lifecycle/export.rs#L517), [admin_socket.rs:253](../../crates/iron-vault/tests/lifecycle/admin_socket.rs#L253), [migration_authorization.rs:281](../../crates/iron-vault/tests/lifecycle/migration_authorization.rs#L281), [migration_prompt.rs:367](../../crates/iron-vault/tests/lifecycle/migration_prompt.rs#L367)
- **What happens:** `a_lock_between_frames...` and `a_stalled_cli...` sleep 300 ms and assume the service is blocked writing a bundle into a full Unix-socket buffer and has not yet sent the end frame; the exact capacity depends on the host's socket buffers, and a large receive window or a fast reader can let the export finish. `a_connection_over_the_cap_is_answered_busy` sleeps 100 ms to let the server accept two held connections. `the_attempt_limit_counts_wrong_passphrases_across_challenges` constructs an exact `AttemptsCoolingDown { retry_after: 30 }` and compares it again after several calls, so a run that crosses a one-second boundary can see 29; the prompt suite already accepts 29 or 30.
- **Why it matters:** these are release-check tests; a spurious failure is expensive and an apparently flaky durability/lock test invites weakening the assertion.
- **Smallest fix:** make the blocked-bundle state observable rather than timed. The simplest change is to enlarge the bundle much beyond any plausible socket buffer (for example dozens of full-size chunks) and wait until the client has received the first frame *and* the lock request has been sent; better, add a test-only gate in the bundle writer or use a socket with a small `SO_RCVBUF` so the block is deterministic. For the connection cap, retry the over-cap connect until `busy` appears within the patience window instead of sleeping once. For the limiter, reuse the 29–30-second range used by `migration_prompt`.
- **Acceptance check:** each test passes on a host with large default Unix-socket buffers and on a loaded runner; the cooling test accepts a whole-second difference without accepting a wrong threshold.

### IT3-05 — The 12-scalar passphrase boundary and Unicode counting are untested

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [init.rs:450](../../crates/iron-vault/tests/lifecycle/init.rs#L450), [export.rs:418](../../crates/iron-vault/tests/lifecycle/export.rs#L418), [vault-initialization.md:219](../../design/vault-initialization.md#L219)
- **What happens:** the rule cases reject an 11-character entry and accept passphrases well over the minimum, but no case accepts exactly 12 Unicode scalar values, and no case distinguishes scalar count from byte count. A rule changed to `> 12`, or to `len()` on the UTF-8 bytes, would still pass every test. The export passphrase check has the same gap for a new bundle passphrase.
- **Why it matters:** the minimum length is a security rule with an explicit counting definition; it is cheap to pin at its boundary and the current tests only pin one side.
- **Smallest fix:** add three cases to the `init` rule test: exactly 12 ASCII characters accepted; 11 ASCII characters plus one two-byte scalar (12 scalars, 13 bytes) accepted; 11 scalars with a multi-byte character (12 bytes but 11 scalars) rejected. Use a fresh state directory for each accepted case because the accepted case writes a vault, and assert `PassphraseRejected` with the "shorter than 12" message for the rejected one. Add the same 12-scalar acceptance case to the export-passphrase rule test if the export path is kept separate.
- **Acceptance check:** the new cases fail if the comparison becomes `> 12` or counts bytes, while the existing 11-character rejection still passes.

### IT3-06 — Envelope/passphrase fixtures are copied across five files

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [migration_authorization.rs:57](../../crates/iron-vault/tests/lifecycle/migration_authorization.rs#L57), [migration_prompt.rs:89](../../crates/iron-vault/tests/lifecycle/migration_prompt.rs#L89), [migration_rejection.rs:154](../../crates/iron-vault/tests/lifecycle/migration_rejection.rs#L154), [export.rs:183](../../crates/iron-vault/tests/lifecycle/export.rs#L183), [host_unlock_linux.rs:61](../../crates/iron-vault/tests/host_unlock_linux.rs#L61)
- **What happens:** each file writes `identity.age` for an operational identity plus a second recipient, seals `operational.age` to a passphrase, and repeats the same passphrase/wrong-passphrase constants, `vault_id` reader and recipient generator. The copies differ in small ways: which vault identity is wrapped, whether `seal_passphrase_envelope_for_tests` is used directly, and whether a host key replaces the second operational recipient.
- **Why it matters:** a change to the envelope format, the work-factor helper or the passphrase constant must be made in five places; a missed copy silently plants a different vault shape and can turn a real regression into a fixture panic or, worse, a test that no longer exercises the intended path.
- **Smallest fix:** add one `common::migration_harness` (or extend `common::approval_harness`) with `write_passphrase_envelopes(lock, fs, vault, passphrase, extra_recipients)` and shared `PASSPHRASE`/`WRONG_PASSPHRASE`/`vault_id` helpers, then have the five files call it. Keep the per-file constants' distinctive values where a test needs to tell its records apart, but derive them in one place.
- **Acceptance check:** only one implementation of the envelope writer remains; `grep` for `write_passphrase_envelope(&lock` in `tests/lifecycle` finds the harness call only, and the authorization, export and host-unlock tests still pass.

### IT3-07 — A misplaced doc comment and a test name that promises more than it checks

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [migration_authorization.rs:35](../../crates/iron-vault/tests/lifecycle/migration_authorization.rs#L35), [migration_prompt.rs:404](../../crates/iron-vault/tests/lifecycle/migration_prompt.rs#L404), [migration-authorization.md:321](../../design/migration-authorization.md#L321)
- **What happens:** the comment "The vault passphrase, a wrong one, and the new export passphrase an owner would choose after authorization" is attached to `fn locked`, so it documents the lock helper as if it were the constants and the constants have no documentation. Separately, `each_refusal_maps_to_its_code_with_a_fixed_message` checks the refusal-to-code table and one cooling message, but not the fixed message of any other refusal despite its name and the design's fixed-phrase rule.
- **Why it matters:** a reader looking for the passphrase meanings finds them on an unrelated function, and the fixed-message contract appears covered when only one phrase is.
- **Smallest fix:** move the constant comment onto the `PASSPHRASE`/`WRONG_PASSPHRASE`/`EXPORT_PASSPHRASE` declarations and give `locked` its own one-line doc. Either rename the mapping test to `each_refusal_maps_to_its_code` or add a table of the exact fixed messages for every refusal (including the wrong-secret, not-this-vault, expired, not-pending, binding-mismatch, unavailable, locked and rate-limited phrases) and assert each.
- **Acceptance check:** `cargo doc`/the source shows the comment on the constants; the test asserts every fixed phrase or its name no longer claims to.

### IT3-08 — A failing assertion prints the typed passphrase

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [migration_authorization.rs:149](../../crates/iron-vault/tests/lifecycle/migration_authorization.rs#L149), [migration_authorization.rs:154](../../crates/iron-vault/tests/lifecycle/migration_authorization.rs#L154)
- **What happens:** the loop over the export passphrase, the approval passphrase and the empty input formats `typed` with `{typed:?}` in the `assert_eq!` failure message. If the assertion fails (for example the service wrongly accepts the export passphrase as a source factor), the typed secret is written to the test's stderr and any archived CI log.
- **Why it matters:** the suite's own rule is that no passphrase reaches the log or output, and a failure is exactly when logs are most likely to be kept and shared. The values are test constants, but the pattern is the one a future test with a real or generated passphrase would copy.
- **Smallest fix:** label the case without its value, for example `("export passphrase", EXPORT_PASSPHRASE)` and `"{case}: expected a wrong-secret refusal"`, or assert with a counter. Never interpolate the `OwnerInput` or the passphrase constant into a message.
- **Acceptance check:** a forced failure prints no passphrase text; `rg '\{typed' crates/iron-vault/tests/lifecycle` finds no assertion message that formats owner input.

### IT3-09 — The host-unlock module doc overstates the passphrase fallback

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [host_unlock_linux.rs:3](../../crates/iron-vault/tests/host_unlock_linux.rs#L3), [host_unlock_linux.rs:174](../../crates/iron-vault/tests/host_unlock_linux.rs#L174), [host_unlock_linux.rs:294](../../crates/iron-vault/tests/host_unlock_linux.rs#L294), [iron-vault-specification.md:863](../../design/iron-vault-specification.md#L863)
- **What happens:** the module says "every other outcome leaves it Locked with passphrase `unlock` still offered". `without_locked_memory_the_handoff_is_never_opened` leaves a Protected/Container service Locked where §14 requires passphrase unlock to be refused with `memory-unprotected`, and `an_uninitialized_vault_stays_locked` leaves a Locked directory with no vault to open. Neither offers the advertised fallback.
- **Why it matters:** a maintainer reading the module would seed a new case on a false invariant and write an assertion that cannot hold.
- **Smallest fix:** say that every *refused handoff* leaves the service Locked for passphrase `unlock` where there is an initialized vault, while a memory refusal leaves it Locked with no passphrase path until the limit is fixed and an uninitialized vault has nothing to unlock. Keep the individual tests' `assert_passphrase_unlock_works` calls where they are valid.
- **Acceptance check:** the module doc matches the case table in `design/tpm-unlock.md` and every test's fallback assertion.

### IT3-10 — The unreadable-clock test never asserts that a reveal happened

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [init.rs:427](../../crates/iron-vault/tests/lifecycle/init.rs#L427), [vault-initialization.md:268](../../design/vault-initialization.md#L268), [vault-initialization.md:304](../../design/vault-initialization.md#L304)
- **What happens:** the test drives a full `init` with a clock whose read fails only at write step 5, and asserts the error text says the clock could not be read and that the shown key opens nothing. It never asserts that exactly one `Reveal` frame was sent (the `Exchanged` helper records reveals but the test ignores them). A regression that fails before the reveal but unconditionally appends the "discard it" sentence would pass.
- **Why it matters:** the design distinguishes advice before and after the reveal precisely because a key the owner may still be holding must not be called dead by a run that never showed one; the test is the evidence for the after-reveal branch.
- **Smallest fix:** assert `exchanged.reveals.len() == 1` (and optionally that the prompt sequence reaches `Type yes once you have saved the recovery key`) before checking the error, and add a pre-reveal failure case that asserts the same error does *not* carry the sentence (the passphrase-rule test already pins fixed messages, but not the reveal tracking).
- **Acceptance check:** removing the reveal frame or moving the clock read before the reveal makes the test fail.

### IT3-11 — `shutdown_abandons_an_exchange...` never checks the exchange was closed

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [admin_socket.rs:384](../../crates/iron-vault/tests/lifecycle/admin_socket.rs#L384)
- **What happens:** the test opens a silent connection, stops the server with a short shutdown grace, and asserts only that the socket file is gone. It does not read the silent connection, so a server that removed the socket but left the exchange task and the connection open would pass.
- **Why it matters:** the test's name is the only admin-socket evidence that open exchanges are abandoned at `shutdown_grace`; the socket-file check is already covered by `shutdown_removes_the_socket_file`.
- **Smallest fix:** keep the silent stream and, after `stop()`, call the file's `assert_closed(&mut silent)` (or a bounded `read` expecting 0) to prove the exchange ended. The stream currently starts with `_silent`; bind it to a name and use it.
- **Acceptance check:** a server change that stops removing the socket file and one that leaves the exchange open fail distinct assertions.

### IT3-12 — The export expired-refusal count is process-wide

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [migration_rejection.rs:289](../../crates/iron-vault/tests/lifecycle/migration_rejection.rs#L289), [migration_rejection.rs:378](../../crates/iron-vault/tests/lifecycle/migration_rejection.rs#L378)
- **What happens:** `Served::events` filters by destination only when the operation has one; an export has none, so `expired_refusals` counts every `migration.authorization-refused` with `refusal = "expired"` in the process-wide log. `expired_between_the_prompt_and_the_check_is_denied` asserts `before + 1`. Any new export-expiry test in the same binary, or a test that logs an expired refusal concurrently, changes the count and fails this test.
- **Why it matters:** the shared log is already the reason the suite filters by vault ID and recipient; the export case is the one place with no filter, making the exact count fragile.
- **Smallest fix:** run the real-export rejection tests under the same `one_at_a_time` turn as `export.rs` (which also helps IT3-02), and keep the exact count within that turn; or assert that the count increased by at least one and that a record with this exchange's message is present, so a duplicate is tolerated. The turn is preferable because the design's "one closing record per challenge" is worth pinning.
- **Acceptance check:** two export-expiry tests run in sequence (or a sibling adds one) still pass; the test does not fail merely because another export ran.

## Preservation checks

- **Every refusal's no-write snapshot.** `init`, `import`, `reset` and the host-unlock cases compare the full directory listing and bytes before and after a refusal (`assert_only_lock_files`, `dest.files()`, `files(&fixture)`, `file_names`). Do not replace these with "the expected files exist" checks; the no-write guarantee is the point.
- **Real work factor.** The tests deliberately seal at `PASSPHRASE_WORK_FACTOR`; fix IT3-02 by serializing the work, not by lowering the factor or using the test-support envelope helpers in the end-to-end paths.
- **Reset's lock-first withdrawal and owner-lock order.** Keep `withdraw_for_reset`'s write-before-discard evidence (`lock_at_manifest_removal == Some(true)` in `reset_writes_the_owner_lock_before_the_discard`) and the failed-write variant, and keep the reset summary/result/audit assertions for foreign names.
- **Owner lock read before the handoff.** `an_explicit_lock_survives_a_restart_until_a_passphrase_unlock` makes the handoff untrusted to prove the owner-lock file is read first; do not weaken that setup when changing the host-unlock tests.
- **Exact audit records and per-test log filters.** `assert_audit_record` checks the exact field set; tests filter shared-log counts by vault ID, destination recipient or approver ID. Keep a unique key on every count when touching IT3-12, and keep the `assert_no_secret_logged` scans over the full shared log.
- **Import crash coverage.** `import_crash_is_discarded` derives the fault point of every write step from a successful trace, including step 1's directory fsync, step 9's first read and step 10's marker unlink. Keep that derivation; a hand-written index list would drift from the write order.
- **The session test really uses `SharedFs`.** The `renamed_into` and `HardLink` assertions at [session_dir_sync.rs:303](../../crates/iron-vault/tests/lifecycle/session_dir_sync.rs#L303) prove the service and bundle writer were traced; keep them when tightening IT3-01.
- **Separate `host_unlock_linux` binary and Linux gating.** The exact `vault.host-unlock` counts rely on the separate binary and `TURN`; keep the module-level `#![cfg(target_os = "linux")]` on every lifecycle file and the own-binary comment in `host_unlock_linux.rs`.
- **One-at-a-time exports and imports.** The shared turn around export/import audit counts and scrypt memory must remain; the fix for IT3-02 should widen its use, not replace it.

## Cross-references

- **S2 — Durable I/O, config dir, state files and locks:** the `assert_trace_properties` helper in `crates/iron-vault-store/src/fault_fs.rs` is shared with the store's durable-write tests; IT3-01's fix belongs there so both units gain the stricter rule.
- **A9 — Service context lifecycle and change commands:** the service-wide migration session held across prompts, the cancellation path used by IT3-03, and the `add` mid-write guard issue noted in that report.
- **IT2 — Credential, import and record-change tests:** `import_linux.rs` owns the one-import rule and the ResetUnfinished import refusal that this unit delegates.
- **IT4 — Signer and TPM-approver tests:** the real recovery-unlock, `recipient add` and TPM approval flows whose failure-injection and expiry cases are outside this unit.
- **IT5 — Service, logging and common harness tests:** the `Captured` shared log, `HandoffDir`, `SharedFs` and the `one_at_a_time` helper if IT3-02 moves it into `common`.
- **v0 acceptance:** [§9](../../design/v0-acceptance.md#L168) (directory fsync and session trace), [§10](../../design/v0-acceptance.md#L189) (export/import), [§11](../../design/v0-acceptance.md#L204) (source-owner authorization); [reset.md release checks](../../design/reset.md#L386) and [migration-bundle.md release checks](../../design/migration-bundle.md#L548) for the per-test mapping.
