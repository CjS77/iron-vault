# Unit A7 — Audit

- Crate: `iron-vault`
- Review unit: `crates/iron-vault/src/audit.rs` and `crates/iron-vault/src/audit/**`
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (opencode)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 4/5 | The binary owns a published event language and the store/admin crates return facts, but several label vocabularies are borrowed verbatim from other contexts, so the audit schema is not fully owned here. |
| Fit for purpose | 3/5 | All 81 catalogue events exist with the right levels and mostly exact fields, and the request record lifecycle is correct, but three field-schema contract breaches and one empty-value defect remain. |
| Parsimony | 4/5 | One event struct and one `emit` per fact, no speculative abstraction; a few fallback labels exist that no current path uses. |
| DRY | 4/5 | Field emission and test helpers are shared cleanly; the same label concept is independently defined in the binary, admin protocol and store, which lets spellings drift. |
| Performance/security | 4/5 | Strong overall: no URLs, bodies, header values, tokens or library text have a field; escaping is applied to names and labels, with one provider-controlled string left unescaped. |
| Documentation | 3/5 | The catalogue is complete and the book is close, but the design contradicts itself on `reason`, `recipients`, `host-unlock` and `deployment_profile`, and stale doc comments remain. |
| Design intent | 3/5 | Most events match the design exactly, yet the field rules (one meaning/type, snake_case labels, no empty values) are broken in several places, so the published schema is not yet what the design says it is. |

**Module overall:** 3.6/5 (mean of the seven axes).

## Assessment

Unit A7 is the binary's published language for administrative and security facts: 81 typed events, one struct per event, each emitting exactly one `tracing` record under `iron-vault.audit`, plus the request record that owns `request.completed` and correlates `response.scrubbed` and `request.defect`. The design is strong where it matters most. Fields are domain types or fixed labels; configured names, approver and recipient labels, foreign file names and HTTP methods are escaped; request bodies, URLs, header values and library error text have no field to enter; the 44 request reason codes are exhaustively mapped and tested. The one-record request lifecycle, including drop, replacement sealing and scrub counting, is carefully built and tested. Weaknesses are schema-contract rather than leakage: three field-name issues violate the design's own field rules — kebab-case fixed labels in login and recipient events, login events reusing `reason` and `outcome` with vocabularies that belong to the request event, and `recipients` being a string list in two events and a number in two others. `vault.reset-failed` writes empty `file` and `removed`, and `vault.foreign-file` lacks the design's promised `remediation`. Tests cover exact field sets for most events but skip the login events and roughly a third of the catalogue, which is how the label issues survived. The module is worth keeping; fix the published schema before adding events.

## Key findings

- **Medium/confirmed — Kebab-case fixed labels in login and recipient events (A7-01).** `credential.login.outcome` emits `same-account` and `account-changed` from [admin/protocol/login.rs](../../crates/iron-vault/src/admin/protocol/login.rs#L57), and `recipient_role`/`recipients` emit `host-unlock` from [recipient_inventory.rs](../../crates/iron-vault-store/src/recipient_inventory.rs#L111), whereas [audit-logging.md](../../design/audit-logging.md#L192) requires snake_case labels; tests pin the kebab spelling at [login_again.rs](../../crates/iron-vault/tests/credentials/login_again.rs#L101) and [vault_events_tests.rs](../../crates/iron-vault/src/audit/vault_events_tests.rs#L49).
- **Medium/confirmed — Login events reuse request-event field names with different vocabularies (A7-02).** `credential.login-refused.reason` receives `ErrorCode::name()` (kebab admin codes) from [admin/login.rs](../../crates/iron-vault/src/admin/login.rs#L295), and `credential.login.outcome` is separate from the request event's `outcome`, although [audit-logging.md](../../design/audit-logging.md#L231) reserves `reason` for request reason codes and [audit-logging.md](../../design/audit-logging.md#L304) defines `outcome` as `success`/`failure`.
- **Medium/confirmed — `recipients` has two JSON types (A7-03).** [vault.rs](../../crates/iron-vault/src/audit/vault.rs#L43) and [migration.rs](../../crates/iron-vault/src/audit/migration.rs#L145) emit a comma-joined string of role names, while [recipient.rs](../../crates/iron-vault/src/audit/recipient.rs#L68) emits a number; the shared-field table says `recipients` is a number ([audit-logging.md](../../design/audit-logging.md#L861)), breaking the one-type rule at [audit-logging.md](../../design/audit-logging.md#L183).
- **Medium/confirmed — `vault.reset-failed` writes empty values instead of omitting them (A7-04).** [reset.rs](../../crates/iron-vault/src/audit/vault/reset.rs#L94) always emits `file` and `removed`, while [service_context/reset.rs](../../crates/iron-vault/src/service_context/reset.rs#L120) returns `""` for a nothing-to-reset or listing failure, contrary to the field rule at [audit-logging.md](../../design/audit-logging.md#L185).
- **Low/confirmed — `vault.foreign-file` has no `remediation` (A7-05).** [vault.rs](../../crates/iron-vault/src/audit/vault.rs#L79) emits only `file`, but the design files this event under Corruption and says each corruption event carries `remediation` ([audit-logging.md](../../design/audit-logging.md#L717)).
- **Low/likely — `count_of` is Linux-only but used by the ungated migration module (A7-06).** [audit.rs](../../crates/iron-vault/src/audit.rs#L70) gates the helper with `target_os = "linux"`, while [migration.rs](../../crates/iron-vault/src/audit/migration.rs#L17) imports it unconditionally, so a non-Linux build of the library has an unresolved import; the helper's comment also misnames the emitters.
- **Low/confirmed — Audit-schema tests cover only part of the catalogue (A7-07).** The event-name test chains 47 of 81 names at [tests.rs](../../crates/iron-vault/src/audit/tests.rs#L464), and `NAMES` omits `LoginAdded`, `LoginRefused`, every approver, reset, upgrade, recovery and migration event; there is no event-name uniqueness test and no audit-module test for the two login events.
- **Low/confirmed — `credential.login.display_name` is provider text written unescaped (A7-08).** [credential.rs](../../crates/iron-vault/src/audit/credential.rs#L108) records the raw string; `VerifiedAccount` rejects control characters but not format characters such as U+202E ([oauth_field.rs](../../crates/iron-vault-kinds/src/oauth_field.rs#L90)), while the approval summary escapes the same text ([accounts.rs](../../crates/iron-vault/src/service_context/approval/accounts.rs#L63)).
- **Low/confirmed — Assorted documentation and label-source drift (A7-09).** The design omits the emitted `container` profile ([audit-logging.md](../../design/audit-logging.md#L121)), `PresenceRefused`'s doc names only `replace`/`rm` ([service_events.rs](../../crates/iron-vault/src/audit/vault/service_events.rs#L112)), `RecordDamage` is rendered through the store's `Display` ([corruption.rs](../../crates/iron-vault/src/audit/corruption.rs#L48)), and `uninitialized` is an unlisted `initialization` label ([reset.rs](../../crates/iron-vault/src/audit/vault/reset.rs#L114)).

## Remediation

[Detailed remediation guide](iron-vault-07-audit-remediation.md)
