# Iron Vault Rust workspace review — high-level overview

Review date: 2026-11-28. Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12` (clean working tree). Reviewer: deepseek-v4-1-flash-1017, with delegated module reviewers.

## What the system is for

Iron Vault is a local credential-injecting proxy. A caller points at a local listener with a caller token; the service identifies the caller, selects and authorizes a route, resolves the stored credential, fills the route's slot, makes a final outgoing-request check, and forwards the request over verified TLS. The caller never receives the provider credential. The security promise is narrow but demanding: refuse unauthorized egress, keep secrets out of caller-reachable memory and logs, preserve authorization across crashes, and keep independent recovery paths.

## Architecture at a glance

Six crates, with a broadly acyclic dependency graph:

```text
iron-vault-policy          pure policy: config validation, caller/route authorization,
                           rate limits, URL/slot construction, final check
        │
        ├── iron-vault-kinds       credential kinds and OAuth wire formats
        │
        ├── iron-vault-tpm-protocol  pure framing, key blob, PIN/auth value
        │
        └── iron-vault-store       vault identity, encrypted records, approvals,
        │                          durable writes, migration, recovery
        │
        └── iron-vault             service binary, CLI, admin protocol, HTTP/TLS
                                   listeners, pipeline, scrubbing, audit, adapters

iron-vault-tpm-signer      only crate linking tss-esapi; depends on tpm-protocol
```

The intended bounded contexts are explicit in `design/glossary.md` and `design/implementation-specification.md`: policy is pure and has a CI dependency guard; kinds owns credential transformation; store owns durable encrypted state; the binary owns adapters and the service state machine; the TPM protocol is shared language; the signer is a separate process boundary so the serving process never links the TPM library.

The authority chain is also explicit: an owner approval signs a config; the store commits it durably and publishes it; the service activates it against the credential catalog; a request loads one admission from the serving snapshot and is either served under that snapshot or refused with `503`. The vault identity is kept in memory only between unlock and lock/stop.

## Scale and evidence

- 597 Rust files, about 164,900 lines including tests.
- About 63,200 lines in `iron-vault` source and 41,300 lines of integration tests; `iron-vault-store` about 35,800 lines; `iron-vault-policy` about 17,500; `iron-vault-kinds` about 3,500; TPM crates about 1,700 combined.
- About 3,475 test functions, 36 ignored tests, and extensive module documentation.
- Workspace lints forbid `unsafe`, `unwrap`, `expect` and `panic!` outside tests. `clippy.toml` disallows ambient proxies, redirects, disabled TLS verification and alternate reqwest constructors. CI adds a policy dependency guard, SPDX check, package-feature check and generated CLI-reference check.
- Preliminary scan: no `HashMap` in the workspace, no production `unsafe`, no production `Command`, and few environment reads, all in documented deployment/activation paths. These are positive signals to verify, not conclusions.
- `Cargo.lock` carries two generations each of `rand`, `rand_core` and `getrandom`, forced by upstream dependencies; this is a tracked maintenance risk, not evidence of a weak random source.

## Where complexity concentrates

The detailed review will spend most effort on:

- `iron-vault/src/admin` (~14k lines): protocol framing, command dispatch, prompt/answer round trips, owner presence and every owner-facing command.
- `iron-vault/src/service_context` (~7k lines): the single state machine, locks, admission pause, unlock/lock lifetime, detached config checks, migration and recipients.
- `iron-vault-store/src/approval` (~8k lines): approval state, envelope verification, transactions, software/TPM signers, recovery.
- The request path: caller identity, final URL/header check, upstream TLS trust, streamed body handling, decompression and scrubbing.
- The TPM boundary: pure protocol, lockout reserve, helper process confinement.

## Review method

The review is decomposed into 37 review units (see [the module index](02-module-index.md)). Each unit gets a module report with seven axis scores, a short assessment and a separate remediation guide. The rubric, severity definitions and evidence rules are in [the reviewer brief](00-reviewer-brief.md). Module reports are folded into six crate reports; those are summarized in the [project report](01-project-report.md). Validation commands and their actual results are recorded in [the validation log](03-validation-log.md).

Scores are unweighted means of module axis scores; project scores are unweighted means of crate scores. High-severity findings are reported independently and are not averaged away. No source, design or configuration file is changed by this review.

## Prior review

`reviews/gpt-6/` contains a high-level overview and project remediation. Its four global findings are re-validated rather than assumed: the Apache-2.0/MPL-2.0 conflict in the implementation specification, stale TPM release-status wording in README, the four-versus-six crate inventory, and duplicate random-source dependency generations. The project report records which still hold.
