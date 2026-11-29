# P4 — Providers, activation and approval summary

- Crate: `iron-vault-policy`
- Review unit: `Provider definitions (provider_definition, endpoint, host_pattern, mechanism), provider request construction (provider_request, form), activation (activation, peer_accounts), the approval summary diff (approval_summary), and their unit tests; the shipped definitions under providers/`
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`module reviewer`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 5/5 | A pure policy context: every definition is a value object valid on construction, activation takes service facts only through `CredentialCatalog`/`AccountDirectory`, and no I/O or another context's storage model leaks in. |
| Fit for purpose | 4/5 | Parsing, sealing, activation, peer resolution and the summary are complete and well tested, but the resource-host check misses PSL wildcard rules, so an over-broad pattern can enroll. |
| Parsimony | 5/5 | Small types with one job each, no dead code or speculative abstraction, and no new dependency beyond the already-present `psl`; only trivial helper duplication. |
| DRY | 5/5 | Canonicalization, escaping and form rendering are shared; `check_form` deliberately duplicates `UpstreamUrl`'s rule for per-rule errors, and the intentional provider/caller URL split is documented. |
| Performance/security | 4/5 | Secrets are redacted, zeroized and confined to fixed headers/forms, and endpoints must match exactly and sit in permitted origins; the PSL wildcard gap weakens the one resource-host boundary. |
| Documentation | 4/5 | Module docs and the reference are unusually precise, but three book passages carry a stale origin-refusal message and the approval-summary docs omit the command-appended accounts section. |
| Design intent | 4/5 | The code follows `design/oauth.md`, `config-approval.md` and the glossary closely; the PSL wildcard case contradicts the stated multi-tenant rationale, and one design section is stale against its own decided question. |

**Module overall:** 4.4/5 (mean of the seven axes).

## Assessment

P4 covers the data-driven OAuth provider definition, the pure provider-request constructor, activation of a validated config against service-held facts, and the deterministic approval summary diff. The design is deliberately small: definitions are value objects validated on construction, the sealed canonical form is byte-pinned, and provider requests are a closed set of plans rendered into fixed headers and form fields. Secret handling is careful: bodies and header values are sized once, wiped on drop and redacted in `Debug`, and a request's URL must equal the purpose's sealed endpoint and lie in the client record's permitted origins. Activation separates policy-invalid faults from route-local unavailability and reports errors deterministically; peer accounts are refused for root, the service account, the overflow uid and per-listener uid aliases, and the resolved uid snapshot is explicit. The summary walks `BTreeMap`/`BTreeSet` order, escapes every configured value and never renders a token hash.

The main weakness is host-pattern validation: `names_public_suffix` checks only the name after `*.`, so patterns whose children PSL makes public suffixes still enroll. Documentation is otherwise strong, with a few stale or omitted statements. A reader should take away that the module is sound and carefully tested, with one host-pattern boundary to close.

## Key findings

- **Medium/confirmed — a wildcard host pattern can admit a public-suffix child.** `HostPattern::names_public_suffix` tests only the name after `*.` ([host_pattern.rs](../../crates/iron-vault-policy/src/provider_definition/host_pattern.rs#L50)), while `matches` accepts a child of that name ([host_pattern.rs](../../crates/iron-vault-policy/src/provider_definition/host_pattern.rs#L35)); PSL wildcard rules such as `*.compute.amazonaws.com` make `x.compute.amazonaws.com` a public suffix even though the bare parent is not, so enrollment accepts the pattern ([provider_definition.rs](../../crates/iron-vault-policy/src/provider_definition.rs#L315)).
- **Low/confirmed — three book passages give a stale origin-refusal message.** The code refuses with `route … sends credential … to <host>:<port>, which its record does not permit` ([activation.rs](../../crates/iron-vault-policy/src/activation.rs#L113), pinned by [activation.rs](../../crates/iron-vault-policy/src/activation.rs#L506)), but [configuration.md](../../book/src/reference/configuration.md#L404), [key-origins.md](../../book/src/cookbook/key-origins.md#L31) and [agent-api-key.md](../../book/src/cookbook/agent-api-key.md#L202) show a shorter "to an origin" form; other cookbook passages show the real form.
- **Low/confirmed — the approval-summary docs omit the accounts section and mistitle the text-only case.** The module says the command writes the header and puts `render` below it ([approval_summary.rs](../../crates/iron-vault-policy/src/approval_summary.rs#L9)), but the service appends an accounts section after `render` ([approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L136), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L441)); `TEXT_ONLY` says "only whitespace or comments changed" ([approval_summary.rs](../../crates/iron-vault-policy/src/approval_summary.rs#L29)) yet also renders for a first approval of an empty config ([approval_summary.rs](../../crates/iron-vault-policy/src/approval_summary.rs#L171)).
- **Low/confirmed — the approval-summary design section claims a listener marker the decided design and code do not have (cross-cutting).** Item 5 says an unbindable listener is marked "takes effect after restart" ([config-approval.md](../../design/config-approval.md#L540)), while the decided open question 2 records that the summary does not mark it ([config-approval.md](../../design/config-approval.md#L629)) and `ApprovalSummary` has no such text.
- **Preservation/confirmed — the sealed-definition and request-binding boundaries must not regress.** Canonical bytes are pinned and `from_canonical` refuses any other encoding while skipping the PSL check ([provider_definition.rs](../../crates/iron-vault-policy/src/provider_definition.rs#L145), [tests.rs](../../crates/iron-vault-policy/src/provider_definition/tests.rs#L124)); a provider request must match its purpose's endpoint and permitted origin, with fixed headers and form fields ([provider_request.rs](../../crates/iron-vault-policy/src/provider_request.rs#L171), [tests.rs](../../crates/iron-vault-policy/src/provider_request/tests.rs#L220)).

## Remediation

[Detailed remediation guide](policy-04-providers-activation-remediation.md)
