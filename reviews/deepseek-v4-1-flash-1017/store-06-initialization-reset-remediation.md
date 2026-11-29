# S6 — remediation guide

## Scope

`iron-vault-store` vault creation and destruction: `src/initialization.rs` (initialization state, `init.unfinished`/`import.unfinished` lifecycle, discards, leftover `recovery.toml` and `locked-by-owner`), `src/initialization/tests.rs` and `tests/import.rs`; `src/init.rs` (`InitStep`, `InitError`, the nine-step write order, the first approval), `src/init/keys.rs` (`NewVaultKeys`, `SealingKeys`), `src/init/passphrases.rs` (`InitPassphrases`, the rules), and `src/init/tests.rs`; `src/reset.rs` (`ResetScope`, `read_unverified_vault_id`, `discard_vault` and the removal order) and `src/reset/tests.rs`. Normative sources are `design/vault-initialization.md`, `design/reset.md`, `design/storage-formats.md`, `design/secret-handling.md`, specification §13 and §16, and the initialization/reset glossary entries.

## Findings

### S6-01 — Reset is blocked by a structurally unreadable manifest

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Fit for purpose / Design intent
- **Evidence:** [reset.rs](../../crates/iron-vault-store/src/reset.rs#L84-L88), [durable.rs](../../crates/iron-vault-store/src/durable.rs#L157-L170), [mac_file.rs](../../crates/iron-vault-store/src/mac_file.rs#L106-L124), [service_context/reset.rs](../../crates/iron-vault/src/service_context/reset.rs#L276-L297), [reset.md](../../design/reset.md#L78-L92)
- **What happens:** For an Initialized vault with no open vault, `reset_plan` calls `read_unverified_vault_id`. That function reads the whole `manifest.age` with `read_state_file(..., MAX_MANIFEST_LEN)`, which refuses a file longer than 1 MiB or any non-regular entry, and `unverified_vault_id` additionally refuses a header shorter than 21 bytes or with a bad magic/version. Any of these makes `reset_plan` return `ResetRefusal::Unreadable`, answered as `reset-failed`; the state-directory path is not offered as the confirmation. A MAC-only damaged manifest (the common bit-flip case) still reads, because the MAC is not checked; truncated, oversized, wrong-magic or non-regular manifests do not.
- **Why it matters:** The reset design opens by naming itself the way out when the service is Unavailable in a recovery row that nothing else repairs. A structurally damaged `manifest.age` makes the vault unopenable in Locked; if the CLI cannot read the ID, the ordered, crash-safe reset is unavailable and the owner must fall back to deleting the state directory by hand. The design's rationale for an unverified ID — "enough for a confirmation, which only has to name which vault the owner meant" — applies equally to a damaged frame, and the design has no fallback for the case it cannot read.
- **Smallest fix:** Let `reset_plan` fall back to the state directory's path when the initialization state is Initialized but `read_vault_id` fails, with `vault: None` and the summary/result marking the ID unknown; `recheck_scope` already skips the ID comparison when `plan.vault` is `None`. Record the decision in `design/reset.md` ("Initialized, vault ID unreadable: the path, unverified"). Optionally, in the same change, give `read_unverified_vault_id` a bounded prefix read (at most 21 bytes, tolerating a larger file) so a valid header still names the vault and only a truly unreadable header falls back.
- **Acceptance check:** A lifecycle test with the service Locked and a manifest truncated to 10 bytes runs `reset`, sees the state directory's path as the confirmation prompt, and ends with the directories empty and `init` able to create a new vault. An oversized manifest appended past `MAX_MANIFEST_LEN` is reset too: with the path fallback it prompts for the path; with the prefix read it prompts for the header's vault ID. A store test with a 2 MiB file whose first 21 bytes are a valid header, if the prefix read is chosen, returns the vault ID rather than `TooLarge`.

### S6-02 — A same-kind retry does not rewrite `init.unfinished`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent / Documentation
- **Evidence:** [vault-initialization.md](../../design/vault-initialization.md#L348-L361), [initialization.rs](../../crates/iron-vault-store/src/initialization.rs#L254-L265), [initialization.rs](../../crates/iron-vault-store/src/initialization.rs#L636-L670), [initialization.rs](../../crates/iron-vault-store/src/initialization.rs#L661)
- **What happens:** The design says that after a discard `init.unfinished` stays "and step 1 then rewrites it". `begin` writes the marker only on Uninitialized and after a kind swap; `discard` ends with `if found == own { Ok(()) }`, so a retry over an unfinished initialization (or an unfinished import by `import`) leaves the existing marker untouched. The store's own step table therefore does not perform a step-1 write on that path.
- **Why it matters:** Under the `FaultFs` model this is safe: every later state-directory write ends with a directory fsync, which makes the earlier marker rename durable before any durable vault file can exist, and a failed directory fsync leaves both the marker and the new file non-durable. But the design states a durable rewrite as part of step 1, and no test asserts either the rewrite or the reasoning; a future reordering that writes a durable state file without a directory fsync would lose the protection the design intended.
- **Smallest fix:** Either implement the design literally — have `discard` (or `begin` on Unfinished) call `write_marker(state, fs, own)` for the same-kind case too — or change `design/vault-initialization.md` and the `init.rs` step table to say the existing marker is kept and explain why the first later directory fsync is sufficient. Add the corresponding trace assertion.
- **Acceptance check:** With the rewrite: a `FaultFs` trace of a retry over an unfinished directory contains a durable replace of `init.unfinished` before the first vault-file write. With the documentation option: the design text matches the code and a comment at `discard` names the fsync-order argument.

### S6-03 — OS random-source failure can panic inside `NewVaultKeys::generate`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Performance/security (robustness) / Documentation
- **Evidence:** [keys.rs](../../crates/iron-vault-store/src/init/keys.rs#L40-L58), [vault_identity.rs](../../crates/iron-vault-store/src/vault_identity.rs#L26-L30), [vault_id.rs](../../crates/iron-vault-store/src/vault_id.rs#L26-L28), [recipient.rs](../../crates/iron-vault-store/src/recipient.rs#L123-L127), [recovery.rs](../../crates/iron-vault-store/src/recovery.rs#L33-L36)
- **What happens:** The doc says generation fails only when the OS random source does. Only `SoftwareSigner::generate` returns a `SignError`; the vault identity, vault ID, operational identity, recovery key and approver ID are built with `age`'s `x25519::Identity::generate()` (OsRng) and `Uuid::new_v4` (getrandom), both of which panic on a random-source failure. The admin handler's `Err` branch ("cannot generate the keys, so nothing was written") is therefore not the only possible outcome; a failing source aborts the handler task instead.
- **Why it matters:** The workspace forbids panics outside tests, and initialization is the one place every key comes into being. The practical exposure is small — a failing OS random source is rare and the connection task is contained — but the public error contract is wrong, and a caller cannot distinguish the two failure modes.
- **Smallest fix:** Generate one seed with `getrandom::fill` (fallible) and derive every key from it with the constructors that take bytes (`StaticSecret::from`, `Uuid::from_bytes`), returning `SignError::Randomness` on failure; or, as the smallest doc-only change, state that only the software signer's failure is returned and the remaining generations abort on a random-source failure, and file the typed-error change separately.
- **Acceptance check:** A test with an injectable RNG that fails returns `Err(SignError::Randomness)` and writes nothing; `NewVaultKeys::generate` has no infallible OsRng call left in its body.

### S6-04 — Docs say every post-step-1 failure leaves Unfinished; step 9's uncertain finish leaves Initialized

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [init.rs](../../crates/iron-vault-store/src/init.rs#L9-L11), [init.rs](../../crates/iron-vault-store/src/init.rs#L254-L260), [initialization.rs](../../crates/iron-vault-store/src/initialization.rs#L159-L165), [initialization.rs](../../crates/iron-vault-store/src/initialization.rs#L276-L308), [init/tests.rs](../../crates/iron-vault-store/src/init/tests.rs#L414-L428)
- **What happens:** The module doc and `initialize`'s doc say a failure at any step after the first leaves a directory that reads Unfinished. `finish_initialization` deliberately reports only the directory-fsync failure after the unlink as `FinishUncertain`, and the vault then reads Initialized; `assert_left_by` allows exactly that.
- **Why it matters:** The commit point's whole purpose is that its last operation can fail after the state has already changed; a reader who believes the universal sentence will mis-handle `FinishUncertain` as a discardable failure.
- **Smallest fix:** Qualify both sentences with "except step 9's `FinishUncertain`, which leaves the vault Initialized and must not be discarded", and point at `InitStateError::FinishUncertain`/`initialize`'s advice.
- **Acceptance check:** `grep` for the two sentences shows the exception; a doc test or review checklist item references `FinishUncertain`.

### S6-05 — `InitStep::Discard` and its `Display` name only an unfinished initialization

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation / Design intent
- **Evidence:** [init.rs](../../crates/iron-vault-store/src/init.rs#L59-L64), [init.rs](../../crates/iron-vault-store/src/init.rs#L103-L107), [initialization.rs](../../crates/iron-vault-store/src/initialization.rs#L234-L243), [init.rs](../../crates/iron-vault-store/src/init.rs#L352-L371)
- **What happens:** `init` discards an unfinished import as well as an unfinished initialization, and a failed marker write after the kind swap is reported with `InitStep::Discard`. The variant's doc and `Display` say "unfinished initialization", so `InitError`'s `Display` (and any caller logging it) can name the wrong run. The audit event is right because `Discarded.kind` carries the actual kind.
- **Why it matters:** The design treats the two runs as different recovery stories (`vault.init-discarded` versus `migration.import-discarded`); a user- or log-facing string that collapses them is the kind of vocabulary drift the glossary rule exists to prevent.
- **Smallest fix:** Reword the variant and `Display` to "discarding the unfinished run (initialization or import), a leftover recovery check record or a stale owner-lock file"; if the team wants the marker write after a swap reported as step 1, pass the found kind into the step selection in `init::begin`, otherwise document why it stays `discard`.
- **Acceptance check:** A unit test asserts `InitStep::Discard.to_string()` mentions both runs, and an init over an unfinished import that fails at the marker write reports `discard` with `Discarded.kind == Import`.

### S6-06 — `InitializedVault.recipients` is documented in the wrong order

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [init.rs](../../crates/iron-vault-store/src/init.rs#L239-L240), [recipient.rs](../../crates/iron-vault-store/src/recipient.rs#L164-L203), [init.rs](../../crates/iron-vault-store/src/init.rs#L383-L408)
- **What happens:** The field says the roles are in the order `identity.age` was wrapped for them. `wrap_identity` iterates a `BTreeSet<RecipientKey>`, so the stanzas are in canonical key order; the vector is built from the fixed `operational, recovery, host-unlock` enrolment array.
- **Why it matters:** The audit event's recipients field is read by the owner and by tests; a future reader may try to zip the roles with the envelope's stanza order and get the wrong attribution.
- **Smallest fix:** Change the doc to "in enrolment order: operational, recovery, and host-unlock when enrolled". If an envelope-order list is ever needed, derive it from `RecipientSet::iter` rather than changing this field.
- **Acceptance check:** The doc no longer claims wrap order; the existing `a_host_unlock_identity_is_a_third_recipient...` and `assert_initialized` tests keep the enrolment order.

### S6-07 — The init leak test does not search for the vault identity

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose (tests) / Documentation
- **Evidence:** [init/tests.rs](../../crates/iron-vault-store/src/init/tests.rs#L38-L45), [init/tests.rs](../../crates/iron-vault-store/src/init/tests.rs#L70-L92), [init/tests.rs](../../crates/iron-vault-store/src/init/tests.rs#L289-L313), [vault_identity.rs](../../crates/iron-vault-store/src/vault_identity.rs#L53-L57)
- **What happens:** The test captures the revealed recovery key's text and the operational identity, then searches every file and the log for those and the two passphrases. It never captures `sealing.vault.secret_text()`, so a bug that wrote the vault identity's `AGE-SECRET-KEY-1…` text in clear to a file or log would pass the test that claims "no secret reaches a file or the log".
- **Why it matters:** The vault identity is the secret all records and the manifest key depend on; it is the one leak this test most needs to catch. The test is otherwise a good end-to-end proof that the sealed files hold no clear text.
- **Smallest fix:** Add the vault identity's secret text to `Secrets` before `initialize_at` (the test module can call `sealing.vault.secret_text()`), and include it in the needles. If the signer key's 32 raw bytes are accessible from the test, add them too; otherwise note the gap.
- **Acceptance check:** `no_secret_reaches_a_file_or_the_log` fails if `write_*` writes `vault.secret_text()` into any state file or the log; the test still passes on the current tree.

### S6-08 — `reset/tests.rs` is not portable: unguarded Unix symlink

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose (tests) — cross-cutting with S2-03
- **Evidence:** [reset/tests.rs](../../crates/iron-vault-store/src/reset/tests.rs#L350-L367)
- **What happens:** `a_store_owned_name_that_is_not_a_regular_file_stops_the_discard_before_any_write` calls `std::os::unix::fs::symlink` without `#[cfg(unix)]`. The store's other symlink/FIFO tests are gated, and the crate carries `cfg(not(unix))` durable paths.
- **Why it matters:** A non-Unix `cargo test -p iron-vault-store` fails to compile, hiding every test in the crate on that target. S2-03 owns the same test; this is the local evidence from S6.
- **Smallest fix:** Split the test: keep the `config.toml` directory case platform-neutral and put the `identity.age` symlink case in a `#[cfg(unix)]` test; or add `#[cfg(unix)]` to the whole test. See S6-11 for the config half.
- **Acceptance check:** A non-Unix test build compiles; on Unix both the symlink and directory cases still run.

### S6-09 — The reset removal order contradicts `reset.md`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent — cross-cutting with S2-01
- **Evidence:** [store_owned.rs](../../crates/iron-vault-store/src/store_owned.rs#L57-L62), [reset.md](../../design/reset.md#L276-L278), [reset.rs](../../crates/iron-vault-store/src/reset.rs#L17-L19), [reset/tests.rs](../../crates/iron-vault-store/src/reset/tests.rs#L158-L160)
- **What happens:** `CONFIG_FILES` removes `config.toml` before `config.toml.pending`; `reset.md` says pending then active. The reset module doc and test pin the code's order.
- **Why it matters:** No safety property depends on the order because `reset.unfinished` is already durable, but the removal order is normative and a future reader cannot tell which document the shared array satisfies. S2-01 owns the fix in `store_owned.rs`; S6's tests must be updated with it.
- **Smallest fix:** Adopt `reset.md` as canonical (`[ActiveSignature, StagedSignature, Pending, Active]`), update the `vault-initialization.md` parenthetical and the reset test's expected suffix; or change `reset.md` and state why.
- **Acceptance check:** A `store_owned` test asserts `CONFIG_FILES` equals the sequence in the design, and `reset/tests.rs`'s removal-order assertion matches it.

### S6-10 — The "a failed directory fsync means the unlink happened" rule is duplicated

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [initialization.rs](../../crates/iron-vault-store/src/initialization.rs#L672-L709), [reset.rs](../../crates/iron-vault-store/src/reset.rs#L303-L314)
- **What happens:** `config_removal`/`state_removal` in `initialization.rs` and `remove` in `reset.rs` each decode a `WriteStep::SyncDir` failure (after the unlink) as "unlinked, but the removal may not be durable", and each carries a comment saying the order in `durable.rs` must stay. The `remove_in` order is one invariant with three interpretations.
- **Why it matters:** A change to `remove_in`'s order (or a new durable-remove step) must be mirrored in both modules; one omission silently reports a failed unlink as a completed removal or vice versa, breaking the `removed`/`discarded.files` audit lists and the crash-resume logic.
- **Smallest fix:** Add one crate-private helper beside `remove_in` (for example `fn unlink_landed(failure: &StepFailure) -> bool` and the two error wrappers), or a documented `removal_outcome` that both modules use, so the rule lives where the unlink does.
- **Acceptance check:** `grep` finds one definition of the "SyncDir after Remove means unlinked" decision; a fault test that fails each durable-remove step still distinguishes `Remove` from `SyncDir` failures in both init and reset.

### S6-11 — The reset test never reaches the config directory's non-regular-file check

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose (tests)
- **Evidence:** [reset/tests.rs](../../crates/iron-vault-store/src/reset/tests.rs#L350-L367), [reset.rs](../../crates/iron-vault-store/src/reset.rs#L230-L252)
- **What happens:** The test creates a directory at `etc/config.toml` to exercise `ensure_regular`, but it also makes `state/identity.age` a symlink. `plan` checks the state removals before the config removals, so the state symlink fails first and the config directory case is never inspected; the test passes even if `ensure_regular` stopped being applied to config names.
- **Why it matters:** The design promises reset never follows or descends into a non-regular store-owned name in either directory. The state half is proved; the config half is not, and a future refactor that checked only `STATE_FILES` would pass the suite.
- **Smallest fix:** Add a second case with an otherwise regular state directory and a directory (or symlink) at `config.toml`, asserting `DiscardFailure::NotARegularFile { file: "config.toml" }`, no marker written, and the directory untouched.
- **Acceptance check:** The new case fails if the config removals are removed from `plan`'s `ensure_regular` loop.

## Preservation checks

- **Initialization-state order and inputs.** Check 0 (`reset.unfinished`) must stay first and decisive; both markers must stay Unrecognized; `init.unfinished` must stay Unfinished only for the allowed names, at most one approver key envelope and a passing config test; `import.unfinished` must allow record/approver families and only `config.toml`; a manifest must stay Initialized whatever else is there; Uninitialized must require the absence of every vault and config file ([initialization.rs](../../crates/iron-vault-store/src/initialization.rs#L479-L549)). The config test must read at most one byte over the 19-byte initial config and judge signatures only beside a config ([initialization.rs](../../crates/iron-vault-store/src/initialization.rs#L564-L592)).
- **Marker lifecycle.** A marker is written durably before any vault file and durably removed last; a discard stops at the first failure, leaves the marker, names every unlinked file, and removes the other command's marker only when the kind changes ([initialization.rs](../../crates/iron-vault-store/src/initialization.rs#L636-L670)). `FinishUncertain` must remain the only post-unlink success ambiguity.
- **Write order and checks.** Keep identity envelope unwrapped for every enrolled identity before the inventory is written; keep the inventory digest taken from the envelope as read back; keep the approver envelope opened as read back; keep the initial config exactly `INITIAL_CONFIG` and the committed version exactly 1 ([init.rs](../../crates/iron-vault-store/src/init.rs#L307-L348), [init.rs](../../crates/iron-vault-store/src/init.rs#L499-L519)).
- **Reveal/key separation.** `NewVaultKeys` must keep the recovery text reachable only through `recovery_secret`, `into_sealing` must drop it, `SealingKeys` must keep the recovery identity only through step 2, and no seam may expose a `SealingKeys` from arbitrary keys ([keys.rs](../../crates/iron-vault-store/src/init/keys.rs#L12-L98)). The leak test must keep proving the revealed text opens the enrolled envelope ([init/tests.rs](../../crates/iron-vault-store/src/init/tests.rs#L139-L161)).
- **Passphrase rules.** Length in Unicode scalar values, the two passphrases different in constant time, and no rule on typing a passphrase to unlock or approve; errors carry no input or length ([passphrases.rs](../../crates/iron-vault-store/src/init/passphrases.rs#L77-L95)).
- **Reset ordering and scope.** `reset.unfinished` before the first removal and removed last; manifest first; identity second; config signatures before configs; each removal skips a gone file and stops at the first error; a non-regular planned name stops before the marker; foreign files stay; `finish_uncertain` is a success with a warning ([reset.rs](../../crates/iron-vault-store/src/reset.rs#L191-L341)).
- **Permissions and failures.** Every created file is `0600` through `durable_replace`; no path is built from a listing entry without `StateFileName`/`ConfigFileName` validation; errors carry names and kinds, never contents ([store_owned.rs](../../crates/iron-vault-store/src/store_owned.rs#L76-L95), [durable.rs](../../crates/iron-vault-store/src/durable.rs#L142-L170)).
- **Tests.** Keep the every-call fault sweeps for fresh init, same-kind discard, marker swap and finish, the power-cut cuts during a discard, and the reset remove/fsync sweep ([init/tests.rs](../../crates/iron-vault-store/src/init/tests.rs#L476-L507), [initialization/tests/import.rs](../../crates/iron-vault-store/src/initialization/tests/import.rs#L202-L245), [reset/tests.rs](../../crates/iron-vault-store/src/reset/tests.rs#L282-L348)).

## Cross-references

- S2 owns `store_owned::CONFIG_FILES` (S2-01) and the Unix-only symlink test in `reset/tests.rs` (S2-03); S6-08 and S6-09 are local evidence for those, not independent defects.
- S1 and S5 own `Vault::create_with_id`, `VaultIdentity`, `RecipientIdentity`, `RecoveryKey`, `VaultId` and the `Arc<VaultIdentity>` sharing; S6-03's typed-RNG change belongs with that key-generation surface.
- S7 owns import's discard and marker swap; `write_checked_identity` and `seal_operational` are shared with init, so any change to the envelope/inventory proof or the marker rewrite lands in both.
- A4/A5/A8 own the reset plan's confirmation fallback (S6-01), the init reveal/confirmation exchange and `step_names`; the store's `InitStateError::Unrecognized` names are escaped only by the binary, so any change to raw names should be checked there.
- The global duplicate `rand`/`rand_core`/`getrandom` generations touch this unit's key generation: age's OsRng and the signer's direct `getrandom` use different generations; no weak source was observed, but the audit cost is the tracked global finding.
