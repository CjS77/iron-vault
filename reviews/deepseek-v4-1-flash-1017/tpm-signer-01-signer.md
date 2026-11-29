# T2 — iron-vault-tpm-signer, the helper process

- Crate: `iron-vault-tpm-signer`
- Review unit: T2 — the whole crate: `lib.rs`, `main.rs`, `message.rs`, `reserve.rs`, `signature.rs`, `helper.rs`, `helper/connection.rs`, `helper/passwd.rs`, `helper/tpm.rs` and `tests/swtpm.rs`
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`opencode`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 5/5 | The helper is the separate TPM adapter the design calls for: its pure rules live in a library whose only workspace dependency is `iron-vault-tpm-protocol`, the binary owns the socket and TPM I/O, and its vocabulary matches the glossary's *TPM signing helper* and *Lockout reserve*. |
| Fit for purpose | 4/5 | The create/sign protocol, key template, refusal order, reserve and signatures are complete and well tested (11 `swtpm` tests reproduced), but the lockout wait reported for a rare `TPM2_Sign` lockout and the untested request deadline are edge gaps. |
| Parsimony | 5/5 | Three focused library modules and four helper modules, seven feature-gated dependencies, no dead abstraction, configuration knob or speculative API; the small `Stop`/`Step` and `with_*` helpers keep each operation readable. |
| DRY | 4/5 | Within the crate the whitelist, reserve and encoding exist once; across crates the low-S rule is repeated in the helper, the store verifier and several test harnesses, and the signable table repeats the store's magics — both are boundary-driven copies reported as T1-03. |
| Performance/security | 4/5 | Strong controls: `SO_PEERCRED` before reading, non-dumpable process, exact three-message whitelist, DA reserve read fresh per request, salted HMAC sessions, key read-back before authorization, and every handle flushed; the test harness's unguarded TCTI and the one-interval lockout wait keep it from a 5. |
| Documentation | 4/5 | Module docs, links and the design rationale are unusually complete; the connection docs promise a whole-response deadline that is only a per-write timeout, and a late or truncated frame is dropped rather than answered `Malformed`. |
| Design intent | 5/5 | Parent and key templates, the refusal order, the salted `TPM2_Create`/`TPM2_Sign`, the reserve formula, the 600-second floor and the status mapping all follow `design/tpm-approval-signer.md`; no undocumented deviation was found. |

**Module overall:** 4.4/5 (mean of the seven axes).

## Assessment

`iron-vault-tpm-signer` is the socket-activated helper that alone opens the TPM for approval signing. Its library holds the three rules that need no TPM — the exact 37/69/89-byte message whitelist, the lockout-reserve arithmetic and the SEC1/low-S encodings — so a plain build tests them without `libtss2`; the binary checks `SO_PEERCRED` before reading, bounds the request with a five-second deadline, creates a deterministic transient parent and a fixed-attribute P-256 key, verifies the loaded key against the pinned point before any authorization, applies the reserve, signs in a salted HMAC session, flushes every handle, and exits after one request. The work is faithful to `design/tpm-approval-signer.md`: the templates, refusal order, status bytes and reserve formula all match. I ran the pure tests (9 passed) and the `swtpm` suite (11 passed), with `cargo fmt` and `clippy` clean. The weaknesses are modest: the test harness trusts `IRON_VAULT_SWTPM` and can change or clear a real TPM, the rare lockout seen at `TPM2_Sign` reports one interval instead of the helper's full wait, the connection docs overstate the write deadline, and the protocol's PIN types are missing from the secret-handling inventory. The production path can be trusted; fix test-harness safety first.

## Key findings

- **Medium/confirmed — The `swtpm` harness can change or clear a real TPM.** [swtpm.rs:48](../../crates/iron-vault-tpm-signer/tests/swtpm.rs#L48) reads `IRON_VAULT_SWTPM` and calls `set_da` before any check, and [swtpm.rs:58](../../crates/iron-vault-tpm-signer/tests/swtpm.rs#L58), [swtpm.rs:68](../../crates/iron-vault-tpm-signer/tests/swtpm.rs#L68) and [swtpm.rs:74](../../crates/iron-vault-tpm-signer/tests/swtpm.rs#L74) then run `tpm2_dictionarylockout`, `tpm2_clear` and `tpm2_changeauth`; only a doc warning and `#[ignore]` stand between a mis-set variable and durable TPM state, while the release script refuses a non-emulator manufacturer at [tpm-signer-check.sh:548](../../scripts/release/tpm-signer-check.sh#L548).
- **Low/likely — A lockout at `TPM2_Sign` reports one interval, not the helper's retry wait.** [tpm.rs:337](../../crates/iron-vault-tpm-signer/src/helper/tpm.rs#L337) returns `reserve.interval_seconds`, whereas [reserve.rs:65](../../crates/iron-vault-tpm-signer/src/reserve.rs#L65) refuses for `(counter − share + 1) × interval`; after lockout the counter is at the maximum, so the service's "try again in N seconds" is far too short ([tpm-approval-signer.md:280](../../design/tpm-approval-signer.md#L280), [tpm-approval-signer.md:397](../../design/tpm-approval-signer.md#L397)).
- **Low/confirmed — Connection documentation and coverage overstate the deadline.** [connection.rs:15](../../crates/iron-vault-tpm-signer/src/helper/connection.rs#L15) calls `REQUEST_DEADLINE` a deadline for a whole response but [connection.rs:49](../../crates/iron-vault-tpm-signer/src/helper/connection.rs#L49) sets only a per-write timeout, and [main.rs:14](../../crates/iron-vault-tpm-signer/src/main.rs#L14) says a bad frame is answered `Malformed` while [main.rs:60](../../crates/iron-vault-tpm-signer/src/main.rs#L60) drops a timeout or EOF without writing; no test exercises the five-second/byte-drip defence at [connection.rs:57](../../crates/iron-vault-tpm-signer/src/helper/connection.rs#L57).
- **Low/confirmed — The TPM PIN and authorization value are missing from the secret-handling inventory (cross-cutting with T1).** [secret-handling.md:12](../../design/secret-handling.md#L12) requires every secret-bearing type to be listed and to have no `Clone`; neither `TpmApprovalPin` nor `TpmAuthValue` appears, and `TpmAuthValue` derives `Clone` at [pin.rs:100](../../crates/iron-vault-tpm-protocol/src/pin.rs#L100), which the service uses at [tpm_helper.rs:168](../../crates/iron-vault/src/service_context/tpm_helper.rs#L168).

## Remediation

[Detailed remediation guide](tpm-signer-01-signer-remediation.md)
