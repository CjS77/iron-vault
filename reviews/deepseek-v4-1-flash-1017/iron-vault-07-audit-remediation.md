# A7 — remediation guide

## Scope

`crates/iron-vault/src/audit.rs` and every submodule: the 81 typed audit events, the request record and its reason codes, corruption and recovery events, and the audit tests. The normative schema is `design/audit-logging.md`; `book/src/reference/audit-log.md` mirrors it, and `design/oauth.md`, `design/vault-initialization.md`, `design/config-approval.md`, `design/migration-*.md`, `design/recipients.md`, `design/approval-signers.md`, `design/recovery*.md` and `design/reset.md` add per-subject details.

The main result is positive: event definitions are complete, every event writes one record at the right level and target, and the request record writes exactly one `request.completed` per request. The defects below are schema-contract issues, not secret leaks.

## Findings

### A7-01 — Fixed labels leak admin/CLI kebab-case into the audit schema

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [admin/protocol/login.rs](../../crates/iron-vault/src/admin/protocol/login.rs#L57) (`same-account`, `account-changed`, documented as "the audit event records it"), [audit/credential.rs](../../crates/iron-vault/src/audit/credential.rs#L109) (`outcome = self.outcome.name()`), [audit/vault.rs](../../crates/iron-vault/src/audit/vault.rs#L43) and [audit/recipient.rs](../../crates/iron-vault/src/audit/recipient.rs#L66) (role names), [iron-vault-store recipient_inventory.rs](../../crates/iron-vault-store/src/recipient_inventory.rs#L111) (`host-unlock`), [audit-logging.md](../../design/audit-logging.md#L192) and [audit-logging.md](../../design/audit-logging.md#L884) (kebab labels become snake_case), [vault_events_tests.rs](../../crates/iron-vault/src/audit/vault_events_tests.rs#L49) and [tests/credentials/login_again.rs](../../crates/iron-vault/tests/credentials/login_again.rs#L101) (the kebab values are pinned by tests).
- **What happens:** `credential.login` writes `outcome` values `same-account` and `account-changed`; `vault.initialized` and `migration.imported` write the enrolled role names in `recipients`, and `recipient.added`/`recipient.removed` write `recipient_role`, each including `host-unlock` when the host-unlock recipient is present. The design's global rule says every fixed vocabulary is lowercase snake_case, and its renamed-label rule explicitly turns kebab into snake. The design itself also spells the role `host-unlock` in the event-fields table and `design/vault-initialization.md`, so the documentation is self-contradictory as well as the code.
- **Why it matters:** operators write queries and alerts against `outcome = "same_account"` and `recipient_role = "host_unlock"` per the rule, and miss these records. Once a dashboard or schema registry has learned one spelling, changing it later is a schema-version break. It also defeats the stated reason for the rule: wire spellings from the admin protocol must not leak into the log.
- **Smallest fix:** add audit-only label functions in the binary, for example `LoginOutcome::audit_label()` returning `added`/`same_account`/`account_changed`/`widened` and a local `recipient_role_label(RecipientRole)` returning `operational`/`recovery`/`added`/`host_unlock`. Use them at every audit emit; leave the CLI/admin wire names alone. Update the `recipient_role` row in `design/audit-logging.md#L851`, the init row in `design/vault-initialization.md#L462`, and `book/src/reference/audit-log.md`. Bump `SCHEMA_VERSION` when the values change.
- **Acceptance check:** audit-module unit tests assert `same_account`, `account_changed` and `host_unlock`; a grep of the audit module's emitted label functions finds no hyphenated fixed label. The existing exact-field tests still pass.

### A7-02 — Login events reuse `reason` and `outcome` for non-request vocabularies

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [audit/credential.rs](../../crates/iron-vault/src/audit/credential.rs#L124) (`reason: &'a str`) and its emit at line 136; [admin/login.rs](../../crates/iron-vault/src/admin/login.rs#L155) builds the event with `reason`, and [admin/login.rs](../../crates/iron-vault/src/admin/login.rs#L295) passes `code.name()` (kebab names, [admin/protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L1023)); [audit/credential.rs](../../crates/iron-vault/src/audit/credential.rs#L109) writes `outcome` from `LoginOutcome`; [audit-logging.md](../../design/audit-logging.md#L231) reserves `reason` for the request event's reason code and says `status`/`reason` are request fields; [audit-logging.md](../../design/audit-logging.md#L304) defines `outcome` as `success`/`failure`; the catalogue at [audit-logging.md](../../design/audit-logging.md#L689) nevertheless gives login events `outcome` and `reason`, and [book/src/reference/audit-log.md](../../book/src/reference/audit-log.md#L137) documents the resulting behaviour.
- **What happens:** one field name has two meanings and two vocabularies. `reason` holds `wrong-state`, `name-taken` or similar admin error-code names in one event and request reason codes such as `not_granted` in another. `outcome` holds `success`/`failure` in `request.completed` and `added`/`same-account`/`account-changed`/`widened` in `credential.login`. Neither login field is in the shared-field table.
- **Why it matters:** "One meaning and one type per field name, across every event" is the central schema rule. A request-reason dashboard that filters `reason` will include admin login failure names, and commands such as `jq 'select(.outcome=="success")'` will not mean what they look like. Adding the login record can make a strict schema registry or a Loki/Elastic query ambiguous even though both values are strings.
- **Smallest fix:** rename the login-refused field to `refusal`, which is already the shared field for a fixed refusal label, and the login field to `login_outcome` (or another event-specific name); emit snake_case values per A7-01. Update the catalogue rows, the book's rows 137–138, and the OAuth design table. Bump `SCHEMA_VERSION`.
- **Acceptance check:** unit tests assert the login event's own field set contains no `reason`/`outcome`; an integration login refusal asserts `refusal` with a snake_case value such as `wrong_state`; the request event's `reason`/`outcome` tests are unchanged.

### A7-03 — `recipients` is a string in two events and a number in two others

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [audit/vault.rs](../../crates/iron-vault/src/audit/vault.rs#L43) and [audit/migration.rs](../../crates/iron-vault/src/audit/migration.rs#L145) emit a comma-joined role-name string; [audit/recipient.rs](../../crates/iron-vault/src/audit/recipient.rs#L55) and line 80 store `recipients: usize`, and lines 68 and 93 emit it as a number; [audit-logging.md](../../design/audit-logging.md#L183) states the one-type rule, the shared table says `recipients` is a number at [audit-logging.md](../../design/audit-logging.md#L861), and the catalogue uses it as a role list at [audit-logging.md](../../design/audit-logging.md#L724) and line 801. Tests pin both types: [vault_events_tests.rs](../../crates/iron-vault/src/audit/vault_events_tests.rs#L49) is a string and line 695 is a number.
- **What happens:** `vault.initialized` and `migration.imported` write `"recipients":"operational,recovery"`; `recipient.added` and `recipient.removed` write `"recipients":3`. This is exactly the Elastic first-record type conflict the field rules warn about: whichever event the indexer sees first fixes the mapping, and a later record of the other type is rejected or coerced.
- **Why it matters:** the log is specified to be consumed without per-tool configuration. `recipient.added.recipients` is a count used for capacity/audit questions; `vault.initialized.recipients` is the enrolled-role record. Overloading the name makes an index or a saved query unreliable across the audit trail.
- **Smallest fix:** keep `recipients` as the number (the shared table and `recipient.added`/`removed`) and rename the role lists to `recipient_roles` in `vault.initialized` and `migration.imported`; or keep the lists and rename the counts to `recipient_count`. Update the two catalogue rows, the book, and both tests; bump `SCHEMA_VERSION`.
- **Acceptance check:** a scan of all 81 event field definitions shows one type per field name; the init/import tests assert `recipient_roles`; the recipient-change tests assert the numeric field; no event emits a `recipients` list.

### A7-04 — `vault.reset-failed` records empty `file` and `removed` instead of omitting them

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [audit/vault/reset.rs](../../crates/iron-vault/src/audit/vault/reset.rs#L78) declares `file` with the doc "empty when no file was", and lines 94 and 96 always record `file` and `removed`; [service_context/reset.rs](../../crates/iron-vault/src/service_context/reset.rs#L120) returns `""` for `NothingToReset` and both listing failures. The field rule is at [audit-logging.md](../../design/audit-logging.md#L185): a field with no value is left out, never an empty string. The only integration test at [tests/lifecycle/reset.rs](../../crates/iron-vault/tests/lifecycle/reset.rs#L808) covers a non-empty removal failure.
- **What happens:** a reset that fails before it finds a vault file, or cannot list the state/config directory, writes `"file":""`; a failure at the `begin` step writes `"removed":""` on every such failure. The event says a file was acted on when none was, and the empty string is a value where the schema says "absent".
- **Why it matters:** this violates an explicit schema invariant in a common error path (a full disk or a vanished directory). Consumers that index `file` cannot distinguish "no file" from a malformed name, and a `file` filter intended to find the failing file silently matches these records. It also keeps the exact field-set tests from being written for this event, because the test would have to bless the empty value.
- **Smallest fix:** make `ResetFailed.file` an `Option<&str>` and `removed` an `Option<&str>` (or `&[String]`) and emit each only when non-empty; map `failure_facts` to `None` for `NothingToReset`/listing errors, and skip `removed` when it is empty. Update the event doc and add a unit test. If the design intends an empty list to be an empty string, state that for list fields once, but keep the scalar `file` absent as the field rule requires.
- **Acceptance check:** a unit test emits `ResetFailed` with `file: None` and no removed files and asserts neither key is present; a failure with a file still asserts both; the existing integration test still passes.

### A7-05 — `vault.foreign-file` lacks the promised `remediation`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation / design intent
- **Evidence:** [audit/vault.rs](../../crates/iron-vault/src/audit/vault.rs#L79) emits only `file`; [audit-logging.md](../../design/audit-logging.md#L715) lists the event under Corruption with only `file`, but [audit-logging.md](../../design/audit-logging.md#L717) says "Each corruption event also carries `remediation`". The book instead lists the event among service/lock events with only `file` ([book/src/reference/audit-log.md](../../book/src/reference/audit-log.md#L98)).
- **What happens:** five of the six corruption events carry a fixed `remediation`; `vault.foreign-file` does not. The design's blanket sentence includes it; the design's row and the book do not.
- **Why it matters:** runbook tooling and alert rules that expect `remediation` on every corruption record will have a hole exactly where `unlock` found an unexpected file, which is the case an administrator must act on. More importantly, the design cannot be read as a single specification while two adjacent sentences disagree.
- **Smallest fix:** decide the event's classification. If it is corruption, add a `FOREIGN_FILE_REMEDIATION` constant (for example, "inspect or move the file aside; the vault does not use it") and emit it, add `remediation` to the catalogue row and the book row, and extend the test. If it is not corruption, move the row and adjust the blanket sentence. Do not leave both documents as they are.
- **Acceptance check:** the event's unit test asserts the same field set the design's row names; the design's corruption table and the blanket sentence agree; the book row matches.

### A7-06 — `count_of` is cfg-gated to Linux while the migration events are not

- **Severity:** low
- **Confidence:** likely
- **Axis:** Fit for purpose
- **Evidence:** [audit.rs](../../crates/iron-vault/src/audit.rs#L70) gates `count_of` with `#[cfg(target_os = "linux")]`; [audit.rs](../../crates/iron-vault/src/audit.rs#L37) declares `pub mod migration` unconditionally; [audit/migration.rs](../../crates/iron-vault/src/audit/migration.rs#L17) imports `count_of` at module scope and uses it in `Imported::emit` (line 141) and `Exported::emit` (line 267). The helper's doc says every count event is emitted by the Linux-only service context, request server or proxy handler, but `migration.imported` and `migration.exported` are emitted by admin command handlers. [audit/vault_events_tests.rs](../../crates/iron-vault/src/audit/vault_events_tests.rs#L23) also imports Linux-only `service_context` types into an ungated test module.
- **What happens:** on any non-Linux target the library has an unresolved import, so even the CLI stubs in `cli.rs` cannot be built. On Linux the code compiles but the comment is wrong about where count events originate.
- **Why it matters:** the crate already has non-Linux `unsupported_platform` stubs, so the library is expected to build far enough to tell the user the platform is unsupported. A cfg-gated pure helper in a shared module is a latent build break and a misleading maintenance comment; a later move of an event into a non-Linux path would fail in a confusing place.
- **Smallest fix:** remove the `cfg` from `count_of` (it is pure `u64::try_from`) or move it to a portable place; correct the comment to name the migration/admin emitters; gate `vault_events_tests` on Linux if it stays dependent on `service_context`. Add a non-Linux `cargo check` job if that platform is meant to build.
- **Acceptance check:** `cargo check -p iron-vault --lib --target <a non-Linux target>` succeeds (or the project states Linux is the only build target and removes the stubs); the helper's doc names all emitting modules.

### A7-07 — Audit-schema tests cover only part of the catalogue

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [audit/tests.rs](../../crates/iron-vault/src/audit/tests.rs#L464) chains only 10 names from `tests.rs`, 32 from [vault_events_tests.rs](../../crates/iron-vault/src/audit/vault_events_tests.rs#L375) and 5 from [config_events_tests.rs](../../crates/iron-vault/src/audit/config_events_tests.rs#L88), against 81 defined event names; `LoginAdded` and `LoginRefused` are absent from `NAMES` and have no `record_of` test. The no-constant-field test at [audit/tests.rs](../../crates/iron-vault/src/audit/tests.rs#L398) only emits those same subsets. There is no test that event names are unique.
- **What happens:** 34 event names are never checked for the `<subject>.<kebab-name>` form, never emitted into the constant-field detector, and have no exact-field-set assertion at the audit-module boundary. The two login events are the clearest gap: the A7-01 and A7-02 defects are invisible to the module's own tests, and only the integration test pins the kebab spelling.
- **Why it matters:** the event name and constant-field rules are the only protection against a schema break that compiles. A duplicated event name or a new event reusing `service` would pass CI. The test suite's `record_of` pattern is good; its coverage is what is partial.
- **Smallest fix:** define one `ALL_EVENTS: &[EventName]` list covering all 81 names, assert uniqueness and the name regex from it, and drive the constant-field detector from it. Add `record_of` tests for `LoginAdded` and `LoginRefused` (including the new field names from A7-02), `HostUnlock`, the reset/upgrade/approver/recipient/recovery/migration events, and the `RecoveryUnlockRefused` "never this event" arms.
- **Acceptance check:** the test count equals the number of `EventName` constants; adding a new event without adding it fails a test; a deliberate duplicate name fails; login events have exact-field tests.

### A7-08 — Provider display name is written to `credential.login` unescaped

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [audit/credential.rs](../../crates/iron-vault/src/audit/credential.rs#L94) takes `display_name: &'a str` and line 108 records it raw; the value comes from the verified account at [service_context/vault_change/account.rs](../../crates/iron-vault/src/service_context/vault_change/account.rs#L340). `VerifiedAccount::new` checks only non-empty, length and `char::is_control` ([oauth_field.rs](../../crates/iron-vault-kinds/src/oauth_field.rs#L90)), which admits Unicode format characters such as U+202E. The same provider text is quoted and escaped for the approval summary at [accounts.rs](../../crates/iron-vault/src/service_context/approval/accounts.rs#L63), and [audit-logging.md](../../design/audit-logging.md#L243) requires caller-controlled log values to go through `escaped`, which also escapes non-ASCII "so a format character such as U+202E cannot reorder what a reader sees".
- **What happens:** a provider or account whose display name contains a bidi/format character reaches the log raw. JSON remains valid (the character is valid UTF-8), but a terminal, a `jq` pretty-print or a rendered log view can display a reordered line; the provider's text is not a configured name and has not been through the policy name rule.
- **Why it matters:** the audit log is intended to be read by an administrator reacting to a security event. A display name is exactly the provider-controlled text the design already treats as untrusted in the summary. The current code is safe for JSON and for control characters, so this is hygiene rather than a parser break; the asymmetry with `approver_label`, `recipient_label` and `summary` is nonetheless a real gap.
- **Smallest fix:** emit `display_name = iron_vault_policy::escaped(self.display_name).as_str()` in `LoginAdded::emit`, and add a test with a U+202E display name (the `VerifiedAccount` constructor accepts it). Update the event doc to say the field is escaped.
- **Acceptance check:** a unit test builds a `LoginAdded` with a bidi display name and asserts the escaped spelling, as `a_foreign_file_name_is_escaped` does; the integration login test still finds an ordinary `naomi@example.com` unchanged.

### A7-09 — Assorted documentation and label-source drift

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** the design's record-shape table lists `deployment_profile` as `protected` or `development` ([audit-logging.md](../../design/audit-logging.md#L121)), but [deployment.rs](../../crates/iron-vault/src/deployment.rs#L105) and the book ([audit-log.md](../../book/src/reference/audit-log.md#L29)) include `container`; [service_events.rs](../../crates/iron-vault/src/audit/vault/service_events.rs#L112) says `PresenceRefused` is for `replace`/`rm` while the design ([audit-logging.md](../../design/audit-logging.md#L626)) and book ([audit-log.md](../../book/src/reference/audit-log.md#L99)) include recipient removal and approver commands; [corruption.rs](../../crates/iron-vault/src/audit/corruption.rs#L48) formats `RecordDamage` through its store `Display`, while `SharedStateDamage` gets a local fixed-label match at line 174, and the module doc at [audit.rs](../../crates/iron-vault/src/audit.rs#L16) claims every fixed value is labelled from this module; [reset.rs](../../crates/iron-vault/src/audit/vault/reset.rs#L114) adds an `uninitialized` label that the catalogue's value list omits ([audit-logging.md](../../design/audit-logging.md#L734)).
- **What happens:** the code, the design and the book disagree in several small places, and one schema label (`damage`) is owned by the store rather than the audit module. `uninitialized` appears unreachable from `ResetConfirmed` because reset refuses when no vault file is present, but the decoder/test should say so.
- **Why it matters:** the audit design is the schema contract for external collectors. A stale profile value or a missing label makes the contract read wrong; a store-owned `Display` can change the log without touching `audit`, which is the split the design's "Where the types live" section exists to prevent. The `uninitialized` label, if reachable through a future reset change, is an unlisted value.
- **Smallest fix:** update `design/audit-logging.md#L121` to include `container`; update the `PresenceRefused` doc comment to match the design; add `record_damage_label(RecordDamage)` beside `shared_state_damage_label` and use it; add `uninitialized` to the design's value list or remove the arm with a comment that it is unreachable. Keep the book's `credential.login` outcome row in step with A7-01/A7-02.
- **Acceptance check:** a grep of the design's profile and initialisation values matches the code's label functions; `record_damage_label` has a test for each variant; the `PresenceRefused` doc names every command the design names.

## Preservation checks

- Keep the typed-event construction: each event has fixed domain-typed fields and one `tracing` call, so a header value or URL has no field to enter. The 73 `audit::` library tests pass at the baseline (verified with `cargo test -p iron-vault --lib audit::`).
- Keep the request record's ownership rules: one `RequestRecord` per request, `RequestFacts` cannot write the event, a replacement seals the handle and clears `upstream_host`/`scrub_matches`, and `end`/`Drop` write exactly once. [audit/request/tests.rs](../../crates/iron-vault/src/audit/request/tests.rs#L80) covers the refusal, replacement, drop, clean cut, scrub and UUID cases.
- Keep the 44 reason codes and their exhaustive `From` mappings; `every_other_source_maps_to_its_reason` and the pipeline tests prove each source maps to one label, and the labels are distinct snake_case.
- Keep the escaping of configured names, approver labels, recipient labels, foreign file names and `http_method`; the tests at `vault_events_tests.rs` and `request/tests.rs` are the model for A7-08's fix.
- Keep the absence of secrets and paths: `corruption_tests` asserts an open emits no state-dir path or secret, and the proxy integration test asserts no token, query value, header value or upstream path reaches the record. Do not add a field to fix a finding that could carry any of these.
- Keep the target separation and constants: `iron-vault.audit` and `iron-vault.request` are not module prefixes; `CONSTANT_FIELDS` are added by `RecordFormat`, and no event may use their names. Keep the `schema_version` bump discipline when A7-01/02/03 change a name, type or label meaning.
- Keep the catalogue coverage: all 81 names exist and each event's level matches `design/audit-logging.md` (INFO/WARN/ERROR per event); the fix should not drop or rename an event without a planned schema bump.

## Cross-references

- A10 (request server/state) and A11 (pipeline/proxy) own the call sites that set `RequestFacts`, `service_close`, `replace_answer` and the scrub count; A7-01/02/03 fixes are in the audit module but their tests may live in A3's login and A4's recipient/approver integration suites.
- A16 (logging) owns `RecordFormat` and `CONSTANT_FIELDS`; A7-09's `deployment_profile` update is a design/book edit supported by `logging.rs` and `deployment.rs`.
- S1 (vault/open reports) and S3/S5 (approval, identity, recovery) own the labels that `audit/corruption.rs`, `audit/approval*` and `audit/vault` consume; A7-09's `RecordDamage` label should stay a store type but be mapped in the binary.
- The design contradictions in A7-01/A7-02/A7-03/A7-05 (`host-unlock`, `reason`, `recipients`, foreign-file remediation) need an owner/design decision, not just a code edit. The coordinator should record which document wins and bump `SCHEMA_VERSION` once for the resulting renames.
- No prior global finding in this review list is directly affected; the duplicate `rand`/`getrandom` generations remain a dependency concern only.
