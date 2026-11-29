# S5 — Identity, passphrases, recipients and recovery

- Crate: `iron-vault-store`
- Review unit: passphrase, envelope, stanza parsing, vault identity and ID, recipients, recipient inventory and its change rule, rewrap, recovery key and record, permitted origins, inventory check, operational identity replacement, secret-type tests
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`module reviewer`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 4/5 | The identity, recipient, passphrase and inventory concepts are separate value types with one vocabulary, and the change rule is pure; two invariants (`NewOperational` pairing and the inventory's role set) are left to callers by design. |
| Fit for purpose | 4/5 | The formats, limits, transactions and error taxonomy are complete and exercised by fault and power-loss sweeps; one caller-supplied envelope is not form-checked, and the inventory check's write paths lack fault tests. |
| Parsimony | 5/5 | No speculative abstraction, dead code or extra dependency in scope; the modules are as small as the three file formats and two file-pair transactions require. |
| DRY | 4/5 | Several localized duplications: the X25519 key wrapper, the 74-byte secret-text length and one read-error label map; the shared predicates (`StanzaKind::is_x25519_or_grease`, `RecipientSet`) are otherwise well factored. |
| Performance/security | 4/5 | Bounds and header checks run before allocation or scrypt, the inventory MAC is constant-time and checked before decryption, and secrets are redacted and zeroized; the unvalidated operational envelope is the one local weakness. |
| Documentation | 4/5 | Module docs are detailed and tied to the design, with exact file and error descriptions; the `AddsOperational` wording contradicts recovery unlock's store-only enroll step. |
| Design intent | 5/5 | Work factors, size bounds, byte layouts, role codes, labels, KATs, transaction order and failure tables match `recipients.md`, `recovery-unlock.md`, `storage-formats.md` and the specification. |

**Module overall:** 4.3/5 (mean of the seven axes).

## Assessment

This unit is the vault's key and recipient layer: it wraps the vault identity into `identity.age` for a set of X25519 recipients, seals the operational identity into `operational.age` under the passphrase, authenticates and binds the recipient inventory, and runs the two file-pair transactions (recipient change and recovery-unlock operational replacement) with staged inventories and read-backs. The care is unusual and visible: every parser is bounded before it can allocate, every header is inspected before key work so a planted scrypt stanza cannot start scrypt, the inventory MAC is verified in constant time before decryption, and the fault tests fail or cut power at every filesystem call. Secret-bearing types are redacted, zeroized and pinned by compile-time assertions. The main weaknesses are maintainability, not security: the X25519 public-key wrapper is duplicated between `RecipientKey` and `VaultPublicKey`, the 74-byte secret-text length is copied in three files, one read-error label map re-implements another, and `replace_operational_identity` writes a caller-supplied sealed envelope before retiring the old operational recipient, so only a documented precondition keeps a programming error from stranding the passphrase path. Documentation is otherwise accurate and tightly tied to the design.

## Key findings

- **Low/confirmed — the new operational passphrase envelope is written unvalidated, and the transaction then retires or strands the old path.** [`NewOperational`](../../crates/iron-vault-store/src/replace_operational.rs#L184) accepts any bytes as `envelope`; [`write_envelope`](../../crates/iron-vault-store/src/replace_operational.rs#L245) only reads the same bytes back. A malformed envelope within the bound is accepted and [`retire`](../../crates/iron-vault-store/src/replace_operational.rs#L255) then removes the old operational recipient; an oversized one is written and then refused by the bounded read-back, leaving the old recipient enrolled but `operational.age` replaced. Either way the passphrase path is dead until a recovery unlock; the pairing with `identity` is documented but not enforced.
- **Low/confirmed — `RecipientKey` and `VaultPublicKey` duplicate the X25519 text wrapper.** Both implement the same `FromStr`, `Display`, `Debug`, `Eq`, `Ord`, `Hash`, `as_age` and constructor over a canonical Bech32 string ([recipient.rs](../../crates/iron-vault-store/src/recipient.rs#L22), [vault_identity.rs](../../crates/iron-vault-store/src/vault_identity.rs#L107)); a change to one can silently diverge.
- **Low/confirmed — the 74-byte identity secret-text length is declared three times.** [passphrase.rs](../../crates/iron-vault-store/src/passphrase.rs#L61), [envelope.rs](../../crates/iron-vault-store/src/envelope.rs#L43) and [export_identity.rs](../../crates/iron-vault-store/src/export_identity.rs#L32) each define `SECRET_TEXT_LEN = 74` for the same `age` format.
- **Low/confirmed — `RecoveryCheckReadError::error_kind_label` re-implements `ReadError::error_kind_label`.** [recovery_record.rs](../../crates/iron-vault-store/src/recovery_record.rs#L211) repeats the three `ReadError` arms instead of delegating to [durable.rs](../../crates/iron-vault-store/src/durable.rs#L124), so a new read-error variant must be added twice.
- **Low/confirmed — the `AddsOperational` wording says only `init` enrolls an operational recipient.** [change.rs](../../crates/iron-vault-store/src/recipient_inventory/change.rs#L38) contradicts [`with_operational`](../../crates/iron-vault-store/src/recipient_inventory/change.rs#L141), which the documented recovery unlock uses; the user-facing message is similarly narrow.
- **Low/confirmed — `complete_staged`'s write paths are not fault-tested.** [complete_staged](../../crates/iron-vault-store/src/inventory_check.rs#L176) performs a replace and a remove that can fail after the commit; only [`settle_staged`](../../crates/iron-vault-store/src/inventory_check/tests.rs#L172) has a failure test.

## Remediation

[Detailed remediation guide](store-05-identity-recipients-recovery-remediation.md)
