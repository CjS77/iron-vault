# Iron Vault Rust workspace review — project report

- Review date: 2026-11-28
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12` (clean working tree at start)
- Reviewer: deepseek-v4-1-flash-1017, with delegated module reviewers
- Rubric and severity definitions: [reviewer brief](00-reviewer-brief.md)
- Validation: [validation log](03-validation-log.md)
- Cross-crate review: [cross-crate-review.md](cross-crate-review.md)
- Project remediation: [project-remediation.md](project-remediation.md)
- Module index: [02-module-index.md](02-module-index.md)

## 1. Mission fit

Iron Vault's mission is to let callers use provider credentials without possessing them. That makes correctness broader than "the proxy forwards requests": the service must refuse unauthorized egress, keep the credential out of caller-reachable values and logs, preserve authorization across crashes and restarts, and keep independent recovery paths. The review assessed the code against that mission, not only against a generic Rust quality bar.

The architecture is unusually well aligned with the mission. Policy decisions are pure and guarded by CI. Kinds own credential transformation. Store owns all durable encryption and never leaks its storage model. The service orchestrates; it does not re-derive policy or re-encrypt records. Only the separate TPM helper links `tss-esapi`, so the serving process never opens the TPM. The authority chain from signed config to admission snapshot is explicit and mostly enforced by types and state transitions.

## 2. Scorecard

Crate scores are unweighted means of their reviewed units; project scores are unweighted means of the six crate scores. High-severity findings are kept visible independently of the averages.

| Crate | DDD | Fit | Parsimony | DRY | Perf/Sec | Docs | Design | Overall |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `iron-vault-policy` | 5.00 | 4.25 | 4.75 | 4.75 | 4.50 | 4.00 | 4.00 | **4.46** |
| `iron-vault-kinds` | 5.00 | 4.00 | 4.50 | 4.00 | 4.50 | 4.00 | 4.50 | **4.36** |
| `iron-vault-store` | 4.86 | 4.14 | 4.71 | 4.29 | 4.29 | 4.00 | 4.29 | **4.37** |
| `iron-vault-tpm-protocol` | 5.00 | 4.00 | 5.00 | 4.00 | 4.00 | 4.00 | 5.00 | **4.43** |
| `iron-vault-tpm-signer` | 5.00 | 4.00 | 5.00 | 4.00 | 4.00 | 4.00 | 5.00 | **4.43** |
| `iron-vault` | 4.32 | 4.00 | 4.23 | 3.95 | 4.05 | 3.59 | 3.95 | **4.01** |
| **Project** | **4.86** | **4.07** | **4.70** | **4.17** | **4.22** | **3.93** | **4.46** | **4.34** |

Crate reports: [policy](policy-99-crate-report.md), [kinds](kinds-99-crate-report.md), [store](store-99-crate-report.md), [TPM protocol](tpm-protocol-99-crate-report.md), [TPM signer](tpm-signer-99-crate-report.md), [`iron-vault`](iron-vault-99-crate-report.md).

Interpretation: the project is in the "strong, localized issues" band overall. DDD architecture is the standout (4.86); documentation is the weakest axis (3.93) and the binary's integration-test units are the weakest group (3.83). The binary is large and carries most of the high-risk findings, but its core invariants are explicit and tested. The TPM crates are small and disciplined, yet one test-harness safety issue is serious enough to rank in the project's top five.

## 3. What is strong

- **Bounded contexts are real, not diagram-only.** Policy is acyclic and I/O-free with a CI dependency guard. Kinds has no storage or network I/O. Store's encoders and durable model are private. The binary consumes public values rather than reaching into store internals. Only the feature-gated TPM signer links `tss-esapi`.
- **One controlled egress path.** The upstream client has one constructor, no ambient proxy, no redirects with credentials, pinned or built-in roots, no retry, and a final policy check immediately before transport. `clippy.toml` blocks the common bypasses. The review found no hidden network endpoint or TLS-verification bypass.
- **Secret types are mostly disciplined.** Secret-bearing types generally hide `Debug`, omit `Clone`/`Display`/serde, zeroize buffers, and use compile-time assertions. Token and digest comparisons use constant time. The exceptions are documented as findings, not hidden.
- **Durable-write engineering is serious.** Atomic replace, fsync/rename ordering, stale-temp sweeps, fault injection, approval transaction ordering, reserved versions and recovery paths are all explicitly modelled and tested. The store's failure taxonomy distinguishes "may have committed" from "did not commit".
- **The test suite is a real asset.** About 3,500 tests pass; the egress tests observe exact requests, the scrubber is tested at every stream split, durable writes are fault-injected, and the acceptance indexes map release checks to tests. The weaknesses are in a handful of oracles that can pass without proving their property, not in the presence of tests.
- **Documentation is abundant and usually precise.** The project has a glossary, a product specification, implementation notes and module-level design text. The documentation findings are mostly stale or overbroad claims, not absent documentation.

## 4. Highest-risk findings

Each finding ends with the action taken in epic EP-51. A commit is the last commit of that ticket on `main`, and the ticket's other commits come just before it.

No deliberate backdoor, hidden credential, production shell-out or authorization-bypass path was found. The security findings below are defects and lifecycle/secret-hygiene weaknesses. That absence is evidence about this review's scope, not a proof of safety.

### 4.1 High — a static or Basic secret can create a record the next open loses

**P-06, confirmed.** `CredentialMaterial::validate` and `basic_kind::validate` enforce content rules but no size ceiling. The admin frame can carry up to 64 KiB. The writer seals and durably writes the record without comparing its length with `MAX_RECORD_FILE_LEN`; the next open's bounded read refuses it as damaged. The result is durable loss of that credential and every route using it becomes unavailable. The fix belongs in the record write path, where it protects every kind. See [K1](kinds-01-resolution-secret-types-remediation.md) and [P-06](project-remediation.md#p-06--bound-a-record-against-the-readers-limit-before-writing-it).

**Action:** Fixed (K-481 `c8d642cc`).

### 4.2 Medium — service-context lifetime and availability

**P-07 / A8 / A9.** A detached config check or approval can reach `enter_ready` after the last `ServiceContext` has dropped and reinstall a `VaultWriter` and vault identity, contrary to the secret-handling rule. The production window is narrow because the last context normally means process exit, but the known issue is real and the same cancellation family appears in `add`, approver changes and recipient removal. Separately, vault opening, durable writes and TPM blob reads run on the single-threaded runtime, so approvals stall the proxy and the `503`s the admission pause promises; one reveal prompt holds the service-wide lock for up to five minutes. See [A8](iron-vault-08-service-context-core-remediation.md), [A9](iron-vault-09-service-context-lifecycle-remediation.md), [A4](iron-vault-04-admin-approval-lifecycle-remediation.md).

**Action:** Fixed (K-450 `0764591a`, K-448 `55028cde`, K-449 `3412d363`, K-458 `fc38a069`, K-459 `735b033c`, K-461 `6bb36317`, K-451 `17720dbf`). Won't Fix: the detached check or approval that outlives the context (A8-01), recorded in `design/known_issues.md`, and the synchronous reads in plan paths (A9-05).

### 4.3 Medium — configuration and listener contract gaps

**P-08 / P-09 / A10.** Duplicate listener endpoints pass validation; two Unix listeners on one path cause the second bind to unlink the first live socket, while a duplicate TCP address fails the second bind. Rate-limit buckets start at the config-check instant rather than when Ready begins, so a slow check grants a burst the reference says cannot exist. A changed systemd-passed listener is discarded on rebuild and cannot reopen until restart. See [P1](policy-01-config-and-value-objects-remediation.md), [P2](policy-02-rate-callers-tokens-remediation.md), [A10](iron-vault-10-state-serving-listeners-remediation.md).

**Action:** Fixed (K-484 `5e8a653e`, K-485 `5c1150a7`, K-460 `c875cc84`).

### 4.4 Medium — secret lifetime in the request path

**A11 / P3.** The proxy handler clones the secret-bearing checked URL; `Admitted` derives `Debug` over the caller query; `Finished` derives `Debug` over a held scrub tail; response header values are dropped unwiped. No production log site was traced to these values, so this is latent disclosure, not observed disclosure, but it contradicts `secret-handling.md` and weakens the "never clones it" guarantee. See [A11](iron-vault-11-pipeline-proxy-scrub-remediation.md), [P3](policy-03-authorization-request-remediation.md).

**Action:** Fixed (K-480 `631cfb5d`, K-476 `a3564e4f`, K-477 `b3745c2c`). Won't Fix: `Finished`'s derived `Debug` over the held tail (A11-03).

### 4.5 Medium — OAuth grant lifecycle

**A3 / A15 / A10 / A14.** `replace` can convert an OAuth refresh record to static/Basic without handing back or revoking the abandoned grant. `login` compares the write with the post-paste record rather than the step-1 record, so a concurrent removal or replacement can go unreported. A rotated refresh token that lives only in a slot is dropped without being offered to revocation. Snapshot epoch pruning can fail an already-admitted request with `token_unavailable`. These are grant-lifecycle defects, not credential disclosure to callers. See [A3](iron-vault-03-admin-credential-commands-remediation.md), [A15](iron-vault-15-token-slots-remediation.md), [A14](iron-vault-14-config-check-vault-change-remediation.md).

**Action:** Fixed (K-454 `ef4386f8`, K-455 `dca7ecf7`, K-530 `be3d9408`, K-474 `003c6f0c`, K-478 `b98424e7`).

### 4.6 Medium — import config-copy atomicity

**A6 / A14.** The CLI writes the checked config copy in place at the final `<bundle>.config.toml` path and only then records it as kept. A kill during the later write can leave a truncated but syntactically valid config under the name printed for approval. The design specifies an in-place write, so this is a design-level atomicity gap as well as a code one. See [A6](iron-vault-06-cli-commands-remediation.md).

**Action:** Fixed (K-453 `d25aa29e`).

### 4.7 Medium — audit schema and missing events

**A7 / A14.** Several login and recipient labels use kebab-case against the snake_case rule; `recipients` is sometimes a string and sometimes a number; login events reuse `reason`/`outcome` with different vocabularies; `vault.reset-failed` writes empty fields; the owner-facing vault-change summary never reaches the audit log; interrupted approver and recipient changes may emit no `change-failed`. The audit log is a published language, so schema drift is a contract defect. See [A7](iron-vault-07-audit-remediation.md).

**Action:** Fixed (K-468 `49dbdcca`, K-456 `80f80eb9`, K-473 `027ee93b`, K-448 `55028cde`, K-449 `3412d363`).

### 4.8 Medium — portability and test-oracle safety

**A5 / A6 / A7 / IT4 / T2.** `mod forget_machine` is unconditional although it imports Linux-only modules, so a non-Linux build stops there; a related ungated `count_of` import and a stale unsupported-platform doc sit nearby. The TPM test harness trusts `IRON_VAULT_SWTPM` and calls destructive `tpm2_*` commands before verifying the target is an emulator; the release script already has the manufacturer guard the harness lacks. Several release-test oracles accept weaker evidence than their names claim: zero request heads, derived power-cut expectations, dropped response fields, and missing partial-secret checks. See [A5](iron-vault-05-cli-shell-remediation.md), [A6](iron-vault-06-cli-commands-remediation.md), [IT4](iron-vault-21-it-signers-remediation.md), [P-10](project-remediation.md#p-10--guard-the-tpm-test-harnesses-before-any-destructive-command).

**Action:** Fixed: Iron Vault is now Linux-only and the platform gates are gone (K-441 `358a1f40`, K-442 `f3fe49a3`, K-443 `5d322247`, K-444 `19b6d85c`, K-445 `3d6b51a7`, K-446 `c8b0acd9`, K-447 `56ceb148`); the zero request heads, dropped response fields and partial-secret checks (K-488 `de407867`, K-494 `60b2070a`). Won't Fix: the `IRON_VAULT_SWTPM` emulator guard (IT4-01, T2-01, P-10) and the derived power-cut expectations (IT2-01).

### 4.9 Low / documentation and governance

**P-01** the implementation specification still mandates Apache-2.0 while the workspace, licence, package and headers are MPL-2.0. **P-02** README and two TPM recipes still say no real-machine TPM check exists, while dated design evidence says the gates were met. **P-03** the implementation structure table lists four crates and misdescribes kinds; the workspace has six. **P-04** two generations each of `rand`, `rand_core` and `getrandom` remain, with forcing dependencies identified and no weak source demonstrated. **P-05** several v0 release gates remain evidence gaps. **P-15** glossary rows and terms lag the public vocabulary. **P-18** three rustdoc warnings. These do not weaken the code's core boundaries, but they make the design record less trustworthy than the code. See [project remediation](project-remediation.md) and [cross-crate review](cross-crate-review.md).

**Action:** Fixed: P-01 and P-03 (K-486 `b7ee31d9`), P-02 (K-495 `7ea9cb48`), P-15 (K-484 `5e8a653e`, K-505 `240d77fe`), P-18 (K-503 `d8e6fbe2`). Won't Fix: P-04 (the duplicate `rand`, `rand_core` and `getrandom` generations remain) and P-05 (the owner chose no action for now, as recorded in K-495).

## 5. Cross-cutting themes

1. **Lifetime and cancellation are security properties.** The vault identity and serving snapshot must not outlive the service, and a committed change must not be published by a task that no longer owns the context. The known-issue family is the sharpest expression; the fix should be structural, not a local `is_alive` check at one call site.
2. **Synchronous work on the current-thread runtime is an availability and pause defect.** The service promises immediate `503` during checking and continues serving during approval. Durable writes, vault opening and TPM reads that block the runtime invalidate that promise. Move them to the blocking pool and release the service-wide lock before prompts.
3. **Secret lifetime needs the same discipline as secret entry.** The code often protects the entry path well, then clones a filled URL, derives `Debug` over a query, or drops a header value unwiped. The fix is to keep the same redaction/zeroization rules at every handoff.
4. **Grant lifecycle is part of credential lifecycle.** Removing or replacing an OAuth record must not silently abandon a live refresh token. The store's `AbandonedGrant` concept is good; the replacement, login and rotation paths do not consistently feed it.
5. **Durable state transitions need one atomicity rule.** The store generally gets commit-point ordering right, but the CLI config copy and some post-await completion paths write or publish outside that rule.
6. **Published languages drift.** Audit labels, glossary claims, CLI exit tables, rustdoc links and design tables are part of the contract. They are currently less reliable than the code, and several module reviews found the same pattern: precise prose that outlives the implementation.
7. **Test oracles must fail when the property fails.** The suite is broad, but a few harnesses can pass by observing less than they claim. The TPM TCTI issue is the most consequential example.

## 6. Prior review status

| Prior finding | Status |
|---|---|
| Apache-2.0 vs MPL-2.0 in implementation specification | Open (P-01) |
| README TPM release status vs dated design evidence | Open and broader: book recipes repeat it (P-02) |
| Implementation table lists four crates | Open (P-03) |
| Duplicate `rand`/`rand_core`/`getrandom` generations | Open; forcing dependencies identified, no weak source (P-04) |
| Detached config-check lifetime issue | Open (P-07) |
| Release-evidence gaps | Open (P-05) |

No prior global finding is fixed at this baseline.

## 7. Validation and limitations

`cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, the policy dependency guard, the SPDX check, the site/version check and `cargo doc --workspace --no-deps` all completed successfully. The default-feature test run passed 3,501 tests with 0 failures and 22 ignored; the ignored TPM/swtpm and real-helper tests were not run. The `dev-mode` and `container` feature suites, packaging checks requiring systemd/root paths, real-provider checks and a third-party vulnerability audit were not part of this review. `cargo doc` produced three warnings, recorded as P-18 and in the [validation log](03-validation-log.md).

This is a source and test review, not a formal security audit, a penetration test, a release certification or a supply-chain audit. The absence of a confirmed backdoor means none was found by this review; it is not proof that none exists.

## 8. Recommended order of work

1. **Fix P-06** (record size bound) and **P-07** (lifetime/cancellation) first. They are the two findings with the clearest security or durable-data consequence.
2. **Fix P-10** (TPM harness guard immediately, before any further TPM test run) and add the missing manufacturer check to both harnesses.
3. **Fix P-08/P-09** and the A10 listener-rebuild behavior together; they share the listener contract.
4. **Move blocking vault/TPM/durable work off the current-thread runtime** and release the service-wide lock before prompts (A4/A8/A9).
5. **Fix the secret-lifetime findings** in the request path (A11/P3) and the OAuth grant-lifecycle findings (A3/A15/A14).
6. **Fix config-copy atomicity** (A6/A14), the audit schema (A7/A14) and the non-Linux gating (A5/A6/A7).
7. **Repair the test oracles** (IT1-IT5) and then re-run the release checks they are supposed to prove.
8. **Reconcile the design record** (P-01, P-02, P-03, P-15, P-18). Do not let documentation debt mask the code fixes above.

## 9. Report index

- High-level overview: [00-overview.md](00-overview.md)
- Reviewer brief and rubric: [00-reviewer-brief.md](00-reviewer-brief.md)
- Module index with all 37 units: [02-module-index.md](02-module-index.md)
- Validation log: [03-validation-log.md](03-validation-log.md)
- Cross-crate review: [cross-crate-review.md](cross-crate-review.md)
- Project remediation: [project-remediation.md](project-remediation.md)
- Crate reports: [policy](policy-99-crate-report.md), [kinds](kinds-99-crate-report.md), [store](store-99-crate-report.md), [TPM protocol](tpm-protocol-99-crate-report.md), [TPM signer](tpm-signer-99-crate-report.md), [`iron-vault`](iron-vault-99-crate-report.md)
- Module reports and individual remediation guides: see [02-module-index.md](02-module-index.md).
