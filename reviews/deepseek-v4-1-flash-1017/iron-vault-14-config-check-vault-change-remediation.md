# A14 — remediation guide

## Scope

`crates/iron-vault/src/config_check.rs` and `config_check/record_upgrade.rs` (recovery, verification, record upgrade, check failure mapping), `vault_change_check.rs` (the pure change check), `vault_change_summary.rs` (the owner-facing summary), and `migration_authorization.rs` with its `challenge`, `pending` and `method` submodules (challenge, nonce, binding digest, single-use slot, owner-method proof and move-only authorization), together with the unit tests beside them. The survey that drives the check, approval recovery and the store's verification are reviewed where this unit calls them; their own reports are S03, S04 and S07.

## Findings

### A14-01 — The summary hides restored routes for needs-login and unusable records

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [vault_change_summary.rs](../../crates/iron-vault/src/vault_change_summary.rs#L62), [vault_change_summary.rs](../../crates/iron-vault/src/vault_change_summary.rs#L135), [standing.rs](../../crates/iron-vault/src/standing.rs#L22), [again.rs](../../crates/iron-vault/src/admin/login/again.rs#L43), [config_check/tests.rs](../../crates/iron-vault/src/config_check/tests.rs#L850)
- **What happens:** `VaultChangeSummary::new` collects every route in `before.unavailable_routes`, including the routes of a record that needs login or is unusable, but `Display` prints `routes available again` only when the old standing is `Damaged` and the change is a replace. A login over a needs-login or unusable account record is exactly such a replace, and its routes serve again after the write, but the owner is shown no restoration line.
- **Why it matters:** the summary is the service's own account of what the authorization will do. Omitting the routes a login brings back gives the owner an incomplete picture, and the module doc states a false reason for the omission ("a healthy record makes none unavailable"; a needs-login record is not damaged but does make its routes unavailable).
- **Smallest fix:** print the line whenever the change is a `Replace` and `available_again` is non-empty, instead of gating on `Standing::Damaged`; keep the existing pinned-CA exclusion. Correct the `new` doc to say that a damaged record also lacks kind and origins, while any non-healthy standing can recover routes. If the design owners want the line only for damaged records, instead correct the doc and state the intended limitation explicitly.
- **Acceptance check:** a unit test with a `CredentialStanding` whose standing is `NeedsLogin(NeedsLoginCause::Refused)`, a `Replace` plan and one unavailable route asserts the text ends in `routes available again: <route>`; the existing damaged-record test and the integration login test still pass.

### A14-02 — The vault change summary is never written to the audit log

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [vault_change_summary.rs](../../crates/iron-vault/src/vault_change_summary.rs#L112), [replace.rs](../../crates/iron-vault/src/admin/replace.rs#L68), [rm.rs](../../crates/iron-vault/src/admin/rm.rs#L82), [credential.rs](../../crates/iron-vault/src/audit/credential.rs#L142), [credential-commands.md](../../design/credential-commands.md#L122)
- **What happens:** the summary is formatted into one or more notices and sent to the CLI; after the write, only `credential.replaced` or `credential.removed` is logged. Those events name the credential, record IDs, kind and origins, but not the route/caller list or the `routes available again` line. No other code logs the notice text.
- **Why it matters:** `credential-commands.md` says "The summary goes to the audit log too." A later reader cannot see what route impact the owner was shown when presence was proved, which weakens the audit trail for credential changes. This is cross-cutting with the admin credential commands (A3/A4) and the audit catalogue (A7).
- **Smallest fix:** emit the summary text as one audit record at the point the change is authorized, or add the summary string to the credential-change event beside its existing fields. Coordinate with A7 because `design/audit-logging.md` is the one place that names event fields; if the catalogue intentionally does not carry the text, record the deviation in the design instead of leaving the current contradiction.
- **Acceptance check:** an integration test running `replace` and `rm` through the admin socket captures the audit records and asserts one record contains the summary's `replace credential <name>`/`remove credential <name>` line and its `routes using` line, and that no secret or config byte is in the record.

### A14-03 — `Busy` conflates lock contention with a pending challenge

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Error mapping / Documentation
- **Evidence:** [pending.rs](../../crates/iron-vault/src/migration_authorization/pending.rs#L22), [migration_authorization.rs](../../crates/iron-vault/src/migration_authorization.rs#L142), [migration.rs](../../crates/iron-vault/src/service_context/migration.rs#L72)
- **What happens:** `ChallengeBusy` is documented and displayed as "a migration challenge is already pending", but `begin_migration` constructs `MigrationRefusal::Busy(ChallengeBusy)` when the service-wide lock is held by an approval, a vault write, an init, a reload or another migration. The admin's `no_authorization` masks the text with a generic busy answer, but the public error type and its docs remain wrong for the lock case.
- **Why it matters:** any library caller, log or future admin path that formats the refusal reports a false cause; the design's step 2 `busy` and step 5 `busy` are different situations.
- **Smallest fix:** either widen the message and docs of `ChallengeBusy`/`MigrationRefusal::Busy` to "another command is running, or a challenge is already pending", or add a distinct `LockBusy` variant and keep the pending-slot message exact. No behavioural change to the admin response is needed.
- **Acceptance check:** a unit test formats both the lock-contention and pending-slot refusals and asserts the message names the right cause (or the admin mapping test asserts the generic message remains).

### A14-04 — The source-owner method trait omits the designed prompt descriptor

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent / Documentation
- **Evidence:** [migration-authorization.md](../../design/migration-authorization.md#L168), [method.rs](../../crates/iron-vault/src/migration_authorization/method.rs#L98), [migration_authorization.rs](../../crates/iron-vault/src/admin/migration_authorization.rs#L124)
- **What happens:** the design says each source-owner method gives its prompt label and whether its input is secret; the sealed `SourceOwnerMethod` exposes only `label`, `approver`, `attempt_limited` and `prove`. The admin hardcodes `secret: true` and maps the two existing `AskableMethod` variants to prompt labels. A later non-secret or touch method cannot describe its prompt through the trait, and the claim in `method.rs` that a new method needs no command change is only true for the existing secret-input shape.
- **Why it matters:** this is an extensibility and design-conformance gap, not a current authorization bug; v0's two methods are both secret prompts, so behaviour is correct today.
- **Smallest fix:** add a small prompt descriptor (`label` plus `secret`) to `SourceOwnerMethod` or to `AskableMethod`, have the admin build `Prompt` from it, and keep the switchable ordering in `AskableMethods`. If the owner prefers the admin to own prompts, update the design and the module doc to say so.
- **Acceptance check:** a unit test asserts each method reports the prompt the admin uses (vault passphrase secret, TPM PIN secret), and the admin's `prompt_label` match disappears or delegates to the method.

### A14-05 — Boundary tests leave the summary and status edges unpinned

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [vault_change_summary/tests.rs](../../crates/iron-vault/src/vault_change_summary/tests.rs#L130), [config_check/tests.rs](../../crates/iron-vault/src/config_check/tests.rs#L299), [migration_authorization/tests.rs](../../crates/iron-vault/src/migration_authorization/tests.rs#L1)
- **What happens:** the summary tests cover only healthy and damaged standings, so A14-01's needs-login/unusable case is untested; the config-check tamper matrix omits `WrongAlgorithm`; there is no unit test for `CheckFailure::Interrupted`, `InvalidConfig::Accounts` or `InvalidConfig::LogDestination` status/detail (the audit tests cover some of these pieces alone); and the migration tests do not exercise `AskableMethods::new` ordering, `none_left` during a cooldown, or the empty-method case, relying on the integration suites.
- **Why it matters:** the boundaries that decide what the owner sees and which `503` category a host failure gets can regress without a failing unit test.
- **Smallest fix:** add the NeedsLogin/Unusable summary test from A14-01, one `WrongAlgorithm` case to the pair matrix, status/detail assertions for `NothingCommitted`, `Accounts` and `LogDestination`, and an `AskableMethods` test for order, cooldown and `none_left`.
- **Acceptance check:** the new tests fail before the corresponding code change and pass after it; the existing integration suites remain green.

### A14-06 — `CheckFailure::status` mislabels non-config failures

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Error mapping / Documentation
- **Evidence:** [config_check.rs](../../crates/iron-vault/src/config_check.rs#L223), [config_check.rs](../../crates/iron-vault/src/config_check.rs#L167), [config_check.rs](../../crates/iron-vault/src/config_check.rs#L246)
- **What happens:** `recovery_status` maps `NothingCommitted` to "policy invalid: config approval does not verify", and every `CheckFailure::Config` renders "policy invalid: config invalid", including an unreadable host account list, an unusable log destination and an internal snapshot mismatch. The method's doc says it names "which part of the check failed".
- **Why it matters:** `status()` is public and is the intended fixed text for an owner-facing status; if it is ever used outside the tests, it points the owner at the wrong repair.
- **Smallest fix:** render the status from the `InvalidConfig`/recovery variant (for example "policy invalid: no approved config" for `NothingCommitted`, "policy invalid: host account list unavailable" for `Accounts`, and "policy invalid: log destination unusable" for `LogDestination`), or document the method as a coarse category and stop claiming it names the failing part.
- **Acceptance check:** tests assert the distinct status texts for `NothingCommitted`, `Accounts` and `LogDestination`, and the existing `recovery` and activation status tests still pass.

## Preservation checks

- **One check path.** `open_and_check` and `check_config` both call the same `run`, and `validate_config`/`activate_config` are shared with config approval, so they cannot disagree about a servable config ([config_check.rs](../../crates/iron-vault/src/config_check.rs#L388), [config_check.rs](../../crates/iron-vault/src/config_check.rs#L444)). Do not split the recovery, activation or client-building steps.
- **Redaction.** `CheckFailure::status`/`detail`, `parse_detail`, `validation_detail` and `activation_detail` deliberately drop quoting values; the leak test covers the origin, parse and tampered-pair paths ([tests.rs](../../crates/iron-vault/src/config_check/tests.rs#L657)). New status text must keep this property.
- **Record upgrade is non-fatal.** `upgrade_records` logs each result and lets the vault serve the version-1 record; the integration test covers success, failure and retry ([record_upgrade_linux.rs](../../crates/iron-vault/tests/record_upgrade_linux.rs#L63)). Do not make an upgrade failure fail the check.
- **Summary determinism.** Routes, callers and origins are collected from `BTreeMap`/`BTreeSet` order and pinned by exact-text tests ([vault_change_summary/tests.rs](../../crates/iron-vault/src/vault_change_summary/tests.rs#L130)); keep the display deterministic and name-safe.
- **Proof chain.** The challenge is single-use, the binding digest covers vault, operation, destination, nonce and both times with a versioned persona, and the authorization is move-only with no public constructor ([challenge.rs](../../crates/iron-vault/src/migration_authorization/challenge.rs#L36), [pending.rs](../../crates/iron-vault/src/migration_authorization/pending.rs#L27), [migration_authorization.rs](../../crates/iron-vault/src/migration_authorization.rs#L220)). None of these properties may be relaxed for the summary or audit fixes.

## Cross-references

- A3/A4: the admin `replace`/`rm`/`login` exchanges own the notices and the migration prompt; A14-02 and A14-04 touch their code.
- A7: the audit catalogue and event fields; A14-02 needs that decision.
- A8/A9: the service context owns `open_and_check` invocation, `MigrationSession` and `VaultChangePlan`; A14-03's lock-busy case is in A9's `begin_migration`, and A8 tracks the known detached-check issue.
- S03/S04/S07: recovery tables, approval verification and the `IVMA` proof payload this unit consumes.
- A15: `held_back` token-slot records passed through `open_and_check`; its semantics belong to the token-slot unit.
