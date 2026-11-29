# S3 — Approval state, envelope, encoding and verification

- Crate: `iron-vault-store`
- Review unit: `Approval state, envelope, encoding and verification: approval.rs, state.rs, state/approver.rs, state/encoding.rs, state/file.rs, state/tests.rs, encoding.rs, verify.rs, verify/tests.rs, recovery.rs, recovery/tests.rs, proof_payload.rs, proof_payload/tests.rs`
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`module reviewer`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 5/5 | Pure value objects and encoders with private fields and fallible constructors; the store owns its MAC frame, `ApprovalState` enforces its own invariants, and no other context's storage model appears. |
| Fit for purpose | 4/5 | Every specified state operation, decode rule, verification step and recovery row is implemented, but Ed25519 key validation accepts non-torsion-free points and a pre-rename directory-fsync failure is misclassified. |
| Parsimony | 5/5 | One module per concept, no speculative abstraction or added dependency; the encoding helpers are small and the test-only surface is cfg-gated. |
| DRY | 5/5 | The manifest, approval state and inventory share `MacFileKind`; all decoders share `Reader`; recovery and the transaction share `verify_signed`; payload, envelope, presence and migration encodings share the same framing helpers. |
| Performance/security | 5/5 | MAC before decrypt, bounded reads, strict Ed25519, low-S ECDSA, constant-time digest/MAC comparisons and no production panic are all present; the Ed25519 gap denies usability rather than authorization. |
| Documentation | 4/5 | Module and storage-format docs are precise and tested against the code, but `ApproverPublicKey` claims every pinned key is usable when a non-torsion-free point is accepted, one shared decode error names the envelope for presence payloads, and the state's SyncDir comment contradicts the durable helper's pre-rename case. |
| Design intent | 4/5 | Spec §12, `config-approval.md` and `storage-formats.md` are followed closely, but the Ed25519 validation does not enforce the "always usable" key rule and a no-file-touched failure is classified as uncertain. |

**Module overall:** 4.6/5 (mean of the seven axes).

## Assessment

S3 is the trust anchor of the approval path: it defines the signed approval payload, the `config.toml.sig` envelope, the sealed and MAC'd `approval.age`, the verifier every config check runs, and the recovery table that decides from the committed approval alone. The implementation is precise. Payload, envelope and state each have one canonical encoding, checked by decoding tests and proptests, and the documented examples are read out of `storage-formats.md`, so code and document cannot drift. The counters are protected by a disk-equality check before every write, a vault-wide state generation, and a partial-restore refusal; fault and power-cut injection at every filesystem call confirm a reserved version is never handed out twice. Verification selects the pinned approver's key by ID, binds the envelope's algorithm to that key, uses `verify_strict` and low-S ECDSA, and checks the committed `(version, digest)` only after the signature. Recovery implements all eight rows, never writes the state, and discards leftovers only after the published pair verifies. Weaknesses are localized: Ed25519 key validation accepts non-torsion-free points, so a pinned approver can be one no standard signer can use; a pre-rename "directory fsync unsupported" failure is reported as an uncertain commit; and one shared decode error is worded for the envelope although presence payloads also raise it. No authorization bypass, secret disclosure or production panic was found.

## Key findings

- **Low/confirmed — Ed25519 key validation accepts non-torsion-free points, so a pinned approver may be unusable by a standard signer.** `ed25519_key` accepts any on-curve point that is not small-order ([approver.rs](../../crates/iron-vault-store/src/approval/state/approver.rs#L225)), including non-canonical encodings, although the type doc promises every approver holds a usable key ([approver.rs](../../crates/iron-vault-store/src/approval/state/approver.rs#L142)); a standard signer's torsion-free key does not verify under such a point, so a buggy or malicious signer can pin an approver that never works; no current service path reaches it (`approver add` generates a torsion-free software key and the TPM uses P-256), so it is a latent gap for a future signer or a store-level caller.
- **Low/confirmed — a missing directory fsync is reported as an uncertain commit though nothing was written (cross-cutting).** `durable_replace` fails its capability check before creating a temp file ([durable.rs](../../crates/iron-vault-store/src/durable.rs#L218), [durable.rs](../../crates/iron-vault-store/src/durable.rs#L260)), but `replace_file` maps every `SyncDir` failure to `WriteUncertain` ([state.rs](../../crates/iron-vault-store/src/approval/state.rs#L661)) and marks the state `unsettled`, contradicting the durable helper's pre-rename case ([durable.rs](../../crates/iron-vault-store/src/durable.rs#L149)); Linux-only v0 is unaffected.
- **Low/confirmed — `ApprovalDecodeError::InvalidApproverId` names the envelope but is raised for presence payloads.** The text says "approval envelope approver ID is not a version 4 UUID" ([approval.rs](../../crates/iron-vault-store/src/approval.rs#L357)) while `PresencePayload::decode` returns it ([proof_payload.rs](../../crates/iron-vault-store/src/approval/proof_payload.rs#L83), [tests.rs](../../crates/iron-vault-store/src/approval/proof_payload/tests.rs#L107)), even though the enum is shared by the other signed messages ([approval.rs](../../crates/iron-vault-store/src/approval.rs#L325)).

## Remediation

[Detailed remediation guide](store-03-approval-state-verify-remediation.md)
