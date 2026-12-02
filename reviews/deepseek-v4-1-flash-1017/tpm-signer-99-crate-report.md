# `iron-vault-tpm-signer` — crate report

- Crate: `iron-vault-tpm-signer`
- Review unit: T2 — the whole crate: `lib.rs`, `main.rs`, `message.rs`, `reserve.rs`, `signature.rs`, `helper.rs`, `helper/connection.rs`, `helper/passwd.rs`, `helper/tpm.rs` and `tests/swtpm.rs`
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`crate synthesizer`)
- Module report: [T2](tpm-signer-01-signer.md)

## 1. Crate role and process/isolation boundary

`iron-vault-tpm-signer` is the TPM signing helper: the separate process that opens the TPM to create and use approval keys, so the process holding every provider secret never links the TPM stack. It is the workspace's only crate that names `tss-esapi`, and the dependency is optional behind the crate's `tpm` feature ([Cargo.toml:22](../../crates/iron-vault-tpm-signer/Cargo.toml#L22), [Cargo.toml:32](../../crates/iron-vault-tpm-signer/Cargo.toml#L32)); the workspace comment records that no other crate depends on it ([Cargo.toml:124](../../Cargo.toml#L124)). The binary is feature-gated ([Cargo.toml:12](../../crates/iron-vault-tpm-signer/Cargo.toml#L12)), so a plain workspace build needs no `libtss2`, and the library's only sibling-crate dependency is `iron-vault-tpm-protocol` ([Cargo.toml:28](../../crates/iron-vault-tpm-signer/Cargo.toml#L28)). The pure library holds the exact 37/69/89-byte message whitelist, the lockout-reserve arithmetic and the SEC1/low-S encodings; the binary owns the socket and all TPM I/O ([lib.rs:1](../../crates/iron-vault-tpm-signer/src/lib.rs#L1)).

The isolation is both link-time and runtime. systemd accepts one connection at a time (`Accept=yes`, `MaxConnections=1`) on an `iron-vault:root` `0600` socket ([iron-vault-tpm-signer.socket:5](../../packaging/linux/iron-vault-tpm-signer.socket#L5)); each instance runs as `iron-vault-tpm` with the `tss` group, `StandardInput=socket`, output to the journal, `DevicePolicy=closed` with only `/dev/tpmrm0`, `LimitCORE=0` and `RuntimeMaxSec=30` ([iron-vault-tpm-signer@.service:4](../../packaging/linux/iron-vault-tpm-signer@.service#L4)). Inside that instance the helper marks itself non-dumpable, checks `SO_PEERCRED` before reading a byte, answers one request and exits, so no request sees another's memory ([main.rs:2](../../crates/iron-vault-tpm-signer/src/main.rs#L2), [main.rs:53](../../crates/iron-vault-tpm-signer/src/main.rs#L53), [connection.rs:31](../../crates/iron-vault-tpm-signer/src/helper/connection.rs#L31)).

## 2. Module scores

T2 covers the whole crate, so the score table has one unit row and no cross-unit averaging:

| Unit | Report | DDD | Fit | Parsimony | DRY | Perf/Sec | Docs | Design | Overall |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| T2 Helper process | [tpm-signer-01](tpm-signer-01-signer.md) | 5 | 4 | 5 | 4 | 4 | 4 | 5 | 4.4 |

The unit's internal modules fall into three groups: `lib.rs` with `message.rs`, `reserve.rs` and `signature.rs` for the pure rules; `main.rs` with `helper/connection.rs` for the socket, peer check and deadline; and `helper/tpm.rs` with `helper/passwd.rs` for the TPM parent/key, sessions and authorization values. `tests/swtpm.rs` is the emulator suite.

## 3. Crate aggregate

Because T2 is the only review unit, the crate aggregate is T2's per-axis score rather than a mean of several units. The arithmetic confirms it:

| Axis | T2 | Crate |
|---|---:|---:|
| DDD architecture | 5 | **5.00** |
| Fit for purpose | 4 | **4.00** |
| Parsimony | 5 | **5.00** |
| DRY | 4 | **4.00** |
| Performance/security | 4 | **4.00** |
| Documentation | 4 | **4.00** |
| Design intent | 5 | **5.00** |

```text
sum of axes = 5 + 4 + 5 + 4 + 4 + 4 + 5 = 31
mean         = 31 / 7 = 4.4286 -> 4.4
```

**Crate overall: 4.4/5.** The crate is identical to T2 in every axis and overall. DDD and Design intent are 5; Parsimony is 5; Fit, DRY, Performance/security and Documentation are 4. No axis falls below 4.

## 4. Key findings and the cross-cutting `swtpm` TCTI issue

Each finding ends with the action taken in epic EP-51. A commit is the last commit of that ticket on `main`, and the ticket's other commits come just before it.

The cross-cutting item is the first finding: the harness accepts whatever TCTI `IRON_VAULT_SWTPM` names and runs destructive `tpm2-*` commands against it. The same defect is IT4-01 in the service tests, so the coordinator should consolidate the guard rather than fix each suite separately.

- **Medium/confirmed — The `swtpm` harness can change or clear a real TPM (cross-cutting with IT4-01).** [swtpm.rs:48](../../crates/iron-vault-tpm-signer/tests/swtpm.rs#L48) reads `IRON_VAULT_SWTPM` at [swtpm.rs:50](../../crates/iron-vault-tpm-signer/tests/swtpm.rs#L50) and calls `set_da` before any check; [swtpm.rs:58](../../crates/iron-vault-tpm-signer/tests/swtpm.rs#L58), [swtpm.rs:68](../../crates/iron-vault-tpm-signer/tests/swtpm.rs#L68) and [swtpm.rs:74](../../crates/iron-vault-tpm-signer/tests/swtpm.rs#L74) then run `tpm2_dictionarylockout`, `tpm2_clear` and `tpm2_changeauth`. Only the doc warning and `#[ignore]` stand between a mis-set variable and durable TPM state, while the release script refuses a non-emulator manufacturer at [tpm-signer-check.sh:546](../../scripts/release/tpm-signer-check.sh#L546). The service suites repeat the pattern at [tpm_approver_linux.rs:56](../../crates/iron-vault/tests/tpm_approver_linux.rs#L56), [tpm_approver_linux.rs:649](../../crates/iron-vault/tests/tpm_approver_linux.rs#L649) and [approver_add_tpm.rs:383](../../crates/iron-vault/tests/signers/approver_add_tpm.rs#L383). See [T2-01](tpm-signer-01-signer-remediation.md#t2-01--the-swtpm-test-harness-can-change-or-clear-a-real-tpm), [IT4-01](iron-vault-21-it-signers-remediation.md#it4-01--the-tpm-harness-trusts-iron_vault_swtpm-before-making-destructive-calls) and [IT4's report](iron-vault-21-it-signers.md).

  **Action:** Won't Fix.
- **Low/likely — A lockout at `TPM2_Sign` reports one interval, not the helper's retry wait.** [tpm.rs:337](../../crates/iron-vault-tpm-signer/src/helper/tpm.rs#L337) returns `reserve.interval_seconds`, whereas [reserve.rs:65](../../crates/iron-vault-tpm-signer/src/reserve.rs#L65) refuses for `(counter − share + 1) × interval`; after lockout the counter is at the maximum, so the service's "try again in N seconds" is far too short ([tpm-approval-signer.md:280](../../design/tpm-approval-signer.md#L280), [tpm-approval-signer.md:397](../../design/tpm-approval-signer.md#L397)). See [T2-02](tpm-signer-01-signer-remediation.md#t2-02--report-the-helpers-retry-wait-when-tpm2_sign-returns-lockout).

  **Action:** Fixed (K-502 `efa6f6a3`).
- **Low/confirmed — Connection documentation and coverage overstate the deadline.** [connection.rs:15](../../crates/iron-vault-tpm-signer/src/helper/connection.rs#L15) calls `REQUEST_DEADLINE` a deadline for a whole response, but [connection.rs:49](../../crates/iron-vault-tpm-signer/src/helper/connection.rs#L49) sets only a per-write timeout; [main.rs:14](../../crates/iron-vault-tpm-signer/src/main.rs#L14) says a bad frame is answered `Malformed` while [main.rs:60](../../crates/iron-vault-tpm-signer/src/main.rs#L60) drops a timeout or EOF without writing; no test exercises the byte-drip defence at [connection.rs:57](../../crates/iron-vault-tpm-signer/src/helper/connection.rs#L57). See [T2-03](tpm-signer-01-signer-remediation.md#t2-03--make-the-connection-deadline-documentation-and-coverage-match-the-code).

  **Action:** Fixed (K-502 `efa6f6a3`).
- **Low/confirmed — The TPM PIN and authorization value are missing from the secret-handling inventory (cross-cutting with T1).** [secret-handling.md:12](../../design/secret-handling.md#L12) requires every secret-bearing type to be listed and to have no `Clone`; neither `TpmApprovalPin` nor `TpmAuthValue` appears, and `TpmAuthValue` derives `Clone` at [pin.rs:100](../../crates/iron-vault-tpm-protocol/src/pin.rs#L100), which the service uses at [tpm_helper.rs:168](../../crates/iron-vault/src/service_context/tpm_helper.rs#L168). Each clone is `Zeroizing`, so this is an undocumented exception rather than a live disclosure. See [T2-04](tpm-signer-01-signer-remediation.md#t2-04--record-the-tpm-pin-and-authorization-value-in-the-secret-handling-inventory-cross-cutting) and [T1](tpm-protocol-01-protocol.md).

  **Action:** Fixed (K-501 `32fd8ed4`).

**Preservation.** The production path is the crate's strongest part: the exact signable whitelist, the reserve formula and 600-second floor, the parent/key templates, the pinned-key check before authorization, the salted HMAC session with parameter encryption, every handle flushed, and the refusal order must not regress. The [T2 remediation guide's preservation checks](tpm-signer-01-signer-remediation.md#preservation-checks) are the regression contract.

## 5. Assessment

`iron-vault-tpm-signer` is the socket-activated helper that alone opens the TPM, and the workspace's only link to `tss-esapi`: the dependency is optional behind `tpm` in this crate ([Cargo.toml:22](../../crates/iron-vault-tpm-signer/Cargo.toml#L22), [Cargo.toml:32](../../crates/iron-vault-tpm-signer/Cargo.toml#L32)), and no other crate depends on it ([Cargo.toml:124](../../Cargo.toml#L124)). The split is deliberate and clean. A dependency-light library holds the exact 37/69/89-byte signable whitelist, the lockout-reserve arithmetic and the SEC1/low-S encodings, so plain tests need no `libtss2`; the feature-gated binary owns the socket and TPM I/O. It checks `SO_PEERCRED` before reading, marks itself non-dumpable, bounds the request with a five-second absolute read deadline, verifies the loaded key against the pinned point before authorization, applies the reserve, signs in a salted HMAC session, flushes every handle and exits after one response. The templates, refusal order, status bytes and reserve formula match `design/tpm-approval-signer.md`; T2 reproduced nine pure tests and eleven `swtpm` tests with `fmt` and `clippy` clean. The production path has no high-severity defect. The weaknesses are narrow: the test harness trusts `IRON_VAULT_SWTPM` before destructive `tpm2-*` calls, the rare `TPM2_Sign` lockout understates the retry wait, the connection docs promise a whole-response write deadline the code does not provide, and two protocol PIN types are missing from the secret inventory. Fix the harness guard first.

## 6. Project context

This crate report is folded into the [project report](01-project-report.md). Full evidence, smallest fixes, acceptance checks and preservation lists are in the [T2 remediation guide](tpm-signer-01-signer-remediation.md); the cross-cutting harness fix is shared with [IT4](iron-vault-21-it-signers.md).
