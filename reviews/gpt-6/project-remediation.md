# Project-wide remediation guide

These findings concern cross-crate architecture, build metadata and documentation. Module-specific issues are in the linked guides in the project report. No source or specification changes were made by this review.

## P-01 — Resolve the conflicting license statements

**Severity:** medium documentation/governance inconsistency. **Confidence:** confirmed. This is a repository consistency finding, not a legal opinion.

Evidence: [workspace manifest](../../Cargo.toml#L10) declares MPL-2.0; source files and AGENTS.md require MPL-2.0 headers. [Implementation specification](../../design/implementation-specification.md#L63) Q-7 and its [license section](../../design/implementation-specification.md#L93) still require Apache-2.0.

An implementer following the design receives contradictory directions about the intended license. Preserve existing source licensing while the owner resolves the conflicting design text; do not mechanically relicense files to satisfy the old prose. Once the intended policy is confirmed, update the two design statements and search maintained release/package documentation for conflicting statements. Validate consistency with Cargo metadata, the root license, package copyright metadata and the SPDX checker. This task is documentation-only unless the owner explicitly requests a licensing change.

## P-02 — Reconcile release-status claims with dated evidence

**Severity:** low documentation defect. **Confidence:** confirmed.

[README lines 68–80](../../README.md#L68) say the TPM unlock and signer have had no real-machine release check. [TPM unlock design](../../design/tpm-unlock.md#L663) says its gate was met on 2026-11-27; [signer design](../../design/tpm-approval-signer.md#L591) says its release check was completed on 2026-11-26. The unlock design's earlier comparison table at line 48 still describes an incomplete run.

Update the introductory status statements and the comparison table from the dated evidence, explicitly retaining the supported OS, skipped cases, manual substitutions and remaining package/Compose/provider gates. Do not turn a passed TPM component check into a claim that the whole product is production-ready. Add links to the exact evidence records. Acceptance: a reader starting at README and following either TPM recipe finds the same current scope and qualifications everywhere.

## P-03 — Complete the architecture inventory

**Severity:** low maintenance gap. **Confidence:** confirmed.

[Implementation structure](../../design/implementation-specification.md#L7) lists four crates, while the workspace also contains `iron-vault-tpm-protocol` and `iron-vault-tpm-signer`. Their manifests establish a valuable process boundary: the service and store depend on the pure protocol; only the helper enables `tss-esapi`.

Add those two crates to the architecture table, explain protocol ownership and the helper's authenticated process boundary, and link the existing TPM signing design. Preserve the acyclic dependency direction. Validate the table against all workspace package manifests and the existing policy dependency guard. Do not add abstractions or split more crates solely to make the diagram symmetrical.

## P-04 — Preserve build and dependency boundaries

**Classification:** preservation checks; no demonstrated backdoor or required dependency upgrade.

The lockfile contains two generations each of `rand`, `rand_core`, and `getrandom`. `age`/its crypto dependencies retain rand 0.8 and rand_core 0.6; proptest uses rand 0.10; ring/rand_core use getrandom 0.2 while uuid, store and tss-esapi use 0.4. These are identifiable upstream constraints, not evidence of a malicious source of randomness. Record the forcing dependency in future upgrade tickets and avoid adding a third generation. Do not force incompatible crypto traits together to reduce a count.

Keep `test-support` out of shipped binaries: the existing `deployment::BUILD_FEATURES` reports it and the Debian build rejects any feature-bearing service binary. CI tests separate development/container profiles and rejects combining them; retain those checks. Verify release artifacts separately from test builds because dev-dependency feature unification intentionally enables test support during tests. A general dependency vulnerability audit and third-party source audit were not part of this review.
