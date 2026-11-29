# Module index

Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`.

Every unit is complete. Scores are copied from the module reports; crate aggregates are in each crate report.

Columns: DDD = DDD architecture; Fit = fit for purpose; Pars = parsimony; Perf = performance/security; Docs = documentation matches code; Design = code matches design intent.

## iron-vault-policy

| ID | Unit | DDD | Fit | Pars | DRY | Perf | Docs | Design | Overall | Report | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| P1 | Config and value objects | 5 | 4 | 5 | 4 | 5 | 4 | 4 | 4.4 | [policy-01-config-and-value-objects.md](policy-01-config-and-value-objects.md) | complete |
| P2 | Rate limits, caller identity and tokens | 5 | 5 | 4 | 5 | 5 | 4 | 4 | 4.6 | [policy-02-rate-callers-tokens.md](policy-02-rate-callers-tokens.md) | complete |
| P3 | Authorization and outgoing request | 5 | 4 | 5 | 5 | 4 | 4 | 4 | 4.4 | [policy-03-authorization-request.md](policy-03-authorization-request.md) | complete |
| P4 | Providers, activation and approval summary | 5 | 4 | 5 | 5 | 4 | 4 | 4 | 4.4 | [policy-04-providers-activation.md](policy-04-providers-activation.md) | complete |

## iron-vault-kinds

| ID | Unit | DDD | Fit | Pars | DRY | Perf | Docs | Design | Overall | Report | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| K1 | Static/basic resolution and secret types | 5 | 4 | 4 | 4 | 4 | 4 | 5 | 4.3 | [kinds-01-resolution-secret-types.md](kinds-01-resolution-secret-types.md) | complete |
| K2 | OAuth login, token and account proof | 5 | 4 | 5 | 4 | 5 | 4 | 4 | 4.4 | [kinds-02-oauth.md](kinds-02-oauth.md) | complete |

## iron-vault-store

| ID | Unit | DDD | Fit | Pars | DRY | Perf | Docs | Design | Overall | Report | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| S1 | Vault, manifest and records | 5 | 4 | 5 | 5 | 4 | 4 | 4 | 4.4 | [store-01-vault-manifest-records.md](store-01-vault-manifest-records.md) | complete |
| S2 | Durable I/O, config dir, state files and locks | 5 | 4 | 5 | 4 | 4 | 4 | 4 | 4.3 | [store-02-durable-config-locks.md](store-02-durable-config-locks.md) | complete |
| S3 | Approval state, envelope, encoding and verification | 5 | 4 | 5 | 5 | 5 | 4 | 4 | 4.6 | [store-03-approval-state-verify.md](store-03-approval-state-verify.md) | complete |
| S4 | Approval transaction and signers | 5 | 4 | 4 | 4 | 4 | 4 | 4 | 4.1 | [store-04-approval-transaction-signers.md](store-04-approval-transaction-signers.md) | complete |
| S5 | Identity, passphrases, recipients and recovery | 4 | 4 | 5 | 4 | 4 | 4 | 5 | 4.3 | [store-05-identity-recipients-recovery.md](store-05-identity-recipients-recovery.md) | complete |
| S6 | Initialization, init and reset | 5 | 4 | 5 | 4 | 4 | 4 | 4 | 4.3 | [store-06-initialization-reset.md](store-06-initialization-reset.md) | complete |
| S7 | Migration, export and import | 5 | 5 | 4 | 4 | 5 | 4 | 5 | 4.6 | [store-07-migration-export-import.md](store-07-migration-export-import.md) | complete |

## TPM crates

| ID | Unit | DDD | Fit | Pars | DRY | Perf | Docs | Design | Overall | Report | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| T1 | `iron-vault-tpm-protocol` | 5 | 4 | 5 | 4 | 4 | 4 | 5 | 4.4 | [tpm-protocol-01-protocol.md](tpm-protocol-01-protocol.md) | complete |
| T2 | `iron-vault-tpm-signer` | 5 | 4 | 5 | 4 | 4 | 4 | 5 | 4.4 | [tpm-signer-01-signer.md](tpm-signer-01-signer.md) | complete |

## iron-vault source

| ID | Unit | DDD | Fit | Pars | DRY | Perf | Docs | Design | Overall | Report | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| A1 | Admin protocol core and transport | 5 | 4 | 5 | 4 | 5 | 4 | 4 | 4.4 | [iron-vault-01-admin-protocol-core.md](iron-vault-01-admin-protocol-core.md) | complete |
| A2 | Admin protocol command messages | 5 | 4 | 5 | 4 | 5 | 4 | 4 | 4.4 | [iron-vault-02-admin-protocol-commands.md](iron-vault-02-admin-protocol-commands.md) | complete |
| A3 | Admin credential and account commands | 5 | 4 | 5 | 4 | 4 | 4 | 3 | 4.1 | [iron-vault-03-admin-credential-commands.md](iron-vault-03-admin-credential-commands.md) | complete |
| A4 | Admin approval, approver, recipient and lifecycle commands | 4 | 4 | 5 | 4 | 3 | 3 | 3 | 3.7 | [iron-vault-04-admin-approval-lifecycle.md](iron-vault-04-admin-approval-lifecycle.md) | complete |
| A5 | CLI shell and service startup | 5 | 4 | 4 | 4 | 4 | 4 | 4 | 4.1 | [iron-vault-05-cli-shell.md](iron-vault-05-cli-shell.md) | complete |
| A6 | CLI command modules | 4 | 4 | 4 | 4 | 4 | 3 | 4 | 3.9 | [iron-vault-06-cli-commands.md](iron-vault-06-cli-commands.md) | complete |
| A7 | Audit | 4 | 3 | 4 | 4 | 4 | 3 | 3 | 3.6 | [iron-vault-07-audit.md](iron-vault-07-audit.md) | complete |
| A8 | Service context core | 4 | 4 | 4 | 4 | 3 | 3 | 4 | 3.7 | [iron-vault-08-service-context-core.md](iron-vault-08-service-context-core.md) | complete |
| A9 | Service context lifecycle and change commands | 4 | 4 | 4 | 4 | 3 | 3 | 4 | 3.7 | [iron-vault-09-service-context-lifecycle.md](iron-vault-09-service-context-lifecycle.md) | complete |
| A10 | Service state, serving, listeners and request server | 4 | 4 | 4 | 4 | 5 | 3 | 4 | 4.0 | [iron-vault-10-state-serving-listeners.md](iron-vault-10-state-serving-listeners.md) | complete |
| A11 | Pipeline, proxy handler and scrubbing | 5 | 4 | 4 | 5 | 4 | 3 | 4 | 4.1 | [iron-vault-11-pipeline-proxy-scrub.md](iron-vault-11-pipeline-proxy-scrub.md) | complete |
| A12 | Content coding | 4 | 4 | 5 | 4 | 4 | 4 | 4 | 4.1 | [iron-vault-12-content-coding.md](iron-vault-12-content-coding.md) | complete |
| A13 | Upstream client and TLS trust | 5 | 5 | 4 | 5 | 5 | 4 | 5 | 4.7 | [iron-vault-13-upstream-tls.md](iron-vault-13-upstream-tls.md) | complete |
| A14 | Config check, vault change and migration authorization | 4 | 4 | 4 | 5 | 5 | 3 | 4 | 4.1 | [iron-vault-14-config-check-vault-change.md](iron-vault-14-config-check-vault-change.md) | complete |
| A15 | Token slots | 5 | 4 | 4 | 4 | 4 | 4 | 4 | 4.1 | [iron-vault-15-token-slots.md](iron-vault-15-token-slots.md) | complete |
| A16 | Logging | 4 | 4 | 5 | 4 | 4 | 4 | 5 | 4.3 | [iron-vault-16-logging.md](iron-vault-16-logging.md) | complete |
| A17 | Deployment, platform and support | 4 | 4 | 4 | 4 | 4 | 3 | 4 | 3.9 | [iron-vault-17-deployment-platform.md](iron-vault-17-deployment-platform.md) | complete |

## Integration tests

| ID | Unit | DDD | Fit | Pars | DRY | Perf | Docs | Design | Overall | Report | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| IT1 | Proxy, upstream and listener tests | 4 | 4 | 3 | 3 | 3 | 4 | 4 | 3.6 | [iron-vault-18-it-proxy-upstream.md](iron-vault-18-it-proxy-upstream.md) | complete |
| IT2 | Credential, import and record-change tests | 4 | 4 | 4 | 3 | 4 | 4 | 4 | 3.9 | [iron-vault-19-it-credentials.md](iron-vault-19-it-credentials.md) | complete |
| IT3 | Lifecycle and host-unlock tests | 4 | 4 | 4 | 3 | 4 | 4 | 4 | 3.9 | [iron-vault-20-it-lifecycle.md](iron-vault-20-it-lifecycle.md) | complete |
| IT4 | Signer and TPM-approver tests | 4 | 4 | 4 | 3 | 4 | 4 | 4 | 3.9 | [iron-vault-21-it-signers.md](iron-vault-21-it-signers.md) | complete |
| IT5 | Service, logging and common harness tests | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 4.0 | [iron-vault-22-it-service-common.md](iron-vault-22-it-service-common.md) | complete |

## Crate reports

| Crate | Report |
|---|---|
| `policy` | [policy-99-crate-report.md](policy-99-crate-report.md) |
| `kinds` | [kinds-99-crate-report.md](kinds-99-crate-report.md) |
| `store` | [store-99-crate-report.md](store-99-crate-report.md) |
| `tpm-protocol` | [tpm-protocol-99-crate-report.md](tpm-protocol-99-crate-report.md) |
| `tpm-signer` | [tpm-signer-99-crate-report.md](tpm-signer-99-crate-report.md) |
| `iron-vault` | [iron-vault-99-crate-report.md](iron-vault-99-crate-report.md) |

## Global reports

| Report |
|---|
| [00-overview.md](00-overview.md) |
| [00-reviewer-brief.md](00-reviewer-brief.md) |
| [01-project-report.md](01-project-report.md) |
| [03-validation-log.md](03-validation-log.md) |
| [cross-crate-review.md](cross-crate-review.md) |
| [project-remediation.md](project-remediation.md) |
