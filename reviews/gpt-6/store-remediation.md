# Store remediation guide

Review resumed 2026-11-30. No source changes or tests performed.

## S1 — Reject oversized records before writing

Confirmed defect; **medium severity, high confidence**. [vault/write.rs](../../crates/iron-vault-store/src/vault/write.rs#L446), lines 446–465, seals and writes without enforcing [load.rs](../../crates/iron-vault-store/src/vault/load.rs#L24)'s 65,536-byte ciphertext limit. [record/encoding.rs](../../crates/iron-vault-store/src/record/encoding.rs#L180) accepts unbounded payloads. A valid Basic credential with a password larger than 64 KiB, or enough permitted origins, succeeds through the library and fails on reopen. Replacement may delete the old healthy file. Production CLI reachability is not established by this store-only finding.

Normative reference: [product §13](../../design/iron-vault-specification.md#13-vault-structure-and-durable-writes), durable, independently usable records.

Minimal repair: typed oversized-record error, a shared plaintext limit before encryption, and actual ciphertext length check before cleanup or filesystem writes. Cover add, replace, update and upgrades. Validate exact limits and oversized origins; assert refusal leaves disk and memory unchanged and every successful write reopens healthy.

## S2 — Do not overwrite an indexed filename before commit

Confirmed defect; **medium integrity severity, extremely low likelihood, high confidence**. [vault/write.rs](../../crates/iron-vault-store/src/vault/write.rs#L310), lines 310–314, recognizes a same-ID digest-prefix collision but merely suppresses superseded cleanup. Lines 348–351 still write the new file before manifest commit; lines 380–387 and 459–471 can discard that same indexed filename on failure. A crash leaves the old manifest pointing at changed bytes; failure cleanup can remove the live record. Approximately 2^-64 collision probability per same-ID rewrite; no practical attack demonstrated.

Normative reference: [storage write ordering](../../design/storage-formats.md#writes) and [product §13](../../design/iron-vault-specification.md#13-vault-structure-and-durable-writes).

Minimal repair: refuse equal old/new filenames before any writes, or reseal with bounded retries. Force equality through the private SealedRecord/prepare_sealed test seam; prove refusal has no filesystem effects and precommit faults preserve the old record.

## Preservation

No specific repair identified in the assessed area. Preserve deterministic encodings, typed errors, redacted secrets, validation on construction, fsync ordering, commit uncertainty and fault-injection tests. Tests should remain behavior-focused; do not consolidate independent expected-byte fixtures into the production encoder.
