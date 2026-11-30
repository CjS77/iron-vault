# Rust workspace review — initial architecture overview

Review dates: 2026-11-28–30. Reviewer: GPT-6 with six delegated review agents. Baseline: `d4ac6625ea71d96449dbe1bd30c0653aaf2d96c5` (initially clean working tree).

Iron Vault is a local credential-injecting proxy. Its mission is to let callers use provider credentials without possessing them. Correctness therefore includes refusing unauthorized egress, protecting secret memory, preserving authorization across crashes, and maintaining independent recovery paths.

The six-crate dependency graph is acyclic: `policy` is the foundational policy model; `kinds` depends on policy; `store` depends on policy, kinds and TPM protocol; the `iron-vault` application depends on those four; the TPM signer depends on the TPM protocol. The signer process keeps the TPM library out of the credential-serving process. The implementation specification lists only the original four crates and needs comparison with the later TPM design.

The planned separation is strong: policy decisions without I/O, credential transformations and OAuth state, filesystem transactions, and application adapters. Detailed review must establish whether the types enforce these boundaries in practice. The main risk concentrations are the application service context, config approval and record transactions, OAuth refresh/revocation concurrency, final URL validation, streamed scrubbing, and authenticated TPM signing.

Review method: establish architecture and normative intent first, then delegate exhaustive source review in six disjoint groups: policy; kinds and TPM crates; store; application admin/CLI; application state/orchestration; remaining application transport/platform modules. The coordinator reviews cross-crate boundaries, validation evidence, coverage and synthesis. Rust tests are included; deployment scripts are consulted as context, not claimed as a complete script audit.

Each Rust file is a review unit (including nested modules, crate roots and test files). Inline submodules belong to their containing file. Each unit receives seven scores in the requested order: DDD architecture, fit for purpose, parsimony, DRY, performance/security, documentation fidelity, design fidelity. Tests are judged on their test role rather than being penalized for lacking domain entities. Scores: 5 near flawless within reviewed scope; 4 strong with localized issues; 3 adequate with improvements; 2 substantial weaknesses; 1 extremely poor. Scores are review judgments, not probabilities or security certifications.

Reports link to separate remediation guides with evidence, consequences, smallest corrective steps and acceptance checks. Clean modules link to preservation checks; absence of a finding does not require invented refactoring. Confirmed defects, maintenance opportunities and unverified release gates are distinguished. Suspicious code is assessed by behavior; malicious intent cannot be inferred from a defect alone.

Crate aggregates use unweighted file/module means; project scores use unweighted means of six crate scores. High-severity findings remain visible independently of averages. No production fixes or specification changes are part of this review.

Current baseline: `9c32432cc1203f02f510502f6be3305126d62264`. Rust source, manifests, README and design are unchanged from the initial baseline; intervening commits contain review documents. Earlier attempts were interrupted by usage limits. Following the user’s restriction, all further writes are confined to this report directory; no code, Kanban, build outputs or other report folders are changed. Final findings are in [the project report](01-project-report.md); evidence is in [validation](03-validation.md).
