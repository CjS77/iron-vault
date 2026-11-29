# Reviewer brief

Baseline commit: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`.

This brief is binding for every module review. Read it before reviewing.

## Hard constraints

- Review only. Do not edit source code, tests, `Cargo.toml`, `Cargo.lock`, `design/`, `book/`, `README.md`, scripts, or anything under `.kanban/`.
- Write only the two files named in your assignment. Nothing else.
- Do not run `sudo`. Do not run git commands that write (no add, commit, checkout, reset, worktree, stash).
- You may run read-only searches and inspect files. Do not run commands that mutate the repository.
- Do not copy secret-like literals, keys, tokens, passphrases or private data into a report. Cite `path:line` and describe.
- Do not include working exploit payloads. Describe the defect and the fix.
- Report behaviour, not inferred intent. Do not call code malicious without evidence of a deliberate bypass; classify defects as defects.

## Output directory

All reports live in:

`/home/code/projects/iron-vault/reviews/deepseek-v4-1-flash-1017/`

Source links in reports must be relative to the report file, for example:

`[config.rs](../../crates/iron-vault-policy/src/config.rs#L120)`

Use GitHub-style `#L<line>` anchors. Cite exact line numbers for findings.

## Seven axes

Score each axis from 1 to 5, with one sentence of rationale.

1. **DDD architecture** — bounded context respected, vocabulary consistent, value objects and aggregates enforce invariants, dependency direction correct, no I/O in a pure context, no leakage of another context's storage model.
2. **Fit for purpose** — the module does its specified job correctly and completely, including errors and edge cases; tests are meaningful and cover the boundary.
3. **Parsimony** — the least design that meets the need; no speculative abstraction, dead code, unnecessary dependency, configuration knob or indirection.
4. **DRY** — no duplicated logic or divergent copies of validation, encoding, error mapping, prompting, file handling or policy checks; shared code has genuinely identical semantics.
5. **Performance/security hazards** — no backdoor, authorization bypass, secret disclosure, TLS/proxy/redirect weakness, path traversal, TOCTOU, injection, weak randomness, non-constant-time secret comparison, fail-open error, panic on hostile input, unbounded allocation, blocking call in async, needless clone or algorithmic bloat. Assess behaviour; do not infer malice.
6. **Documentation matches code** — module docs, doc comments, examples, README/book/design claims and generated reference precisely describe what the code does. Stale or contradictory statements are findings.
7. **Code matches design intent** — implementation follows the product specification, implementation specification, glossary and relevant design document, including error codes, state transitions and invariants. A deliberate, documented deviation is not a defect; an undocumented one is.

### Score rubric

| Score | Meaning |
|---|---|
| 5 | Near flawless in reviewed scope; at most nitpicks |
| 4 | Strong; localized low/medium issues |
| 3 | Adequate; several improvements needed |
| 2 | Substantial weaknesses or one high-severity issue |
| 1 | Extremely poor; pervasive or critical failure |

Scores are review judgments, not security certifications.

## Severity and confidence

- **Critical** — realistic credential disclosure, authorization bypass, or trivial vault corruption.
- **High** — security boundary weakened, durable data loss, deterministic wrong authorization, crash on hostile input, or a release-blocking design violation.
- **Medium** — correctness defect in an edge case, material resource/performance issue, or documentation materially wrong.
- **Low** — maintainability, duplication, stale non-normative doc, minor inefficiency.
- **Preservation** — good behaviour that should not be lost; not a defect.

Confidence: **confirmed** (read or reproduced), **likely** (strong static evidence), **unverified** (needs runtime/hardware evidence).

## Report template

Your module report must use exactly this structure:

```markdown
# <Unit ID> — <unit name>

- Crate: `<crate>`
- Review unit: `<scope>`
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`<agent label>`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | x/5 | ... |
| Fit for purpose | x/5 | ... |
| Parsimony | x/5 | ... |
| DRY | x/5 | ... |
| Performance/security | x/5 | ... |
| Documentation | x/5 | ... |
| Design intent | x/5 | ... |

**Module overall:** x.x/5 (mean of the seven axes).

## Assessment

<150–250 words. What the module is for, what is strong, what is weak, and what a reader should take away.>

## Key findings

- **<severity>/<confidence> — <title>.** <One or two sentences with `path:line` evidence.>
- ...

## Remediation

`Detailed remediation guide: <unit>-remediation.md`
```

If there are no findings, write `- No material findings.` and still link a guide containing preservation checks.

## Remediation guide template

```markdown
# <Unit ID> — remediation guide

## Scope

<Files and behaviour covered.>

## Findings

### <UNIT>-01 — <title>

- **Severity:** high
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** `path/to/file.rs:123`, `path/to/other.rs:45`
- **What happens:** <precise behaviour>
- **Why it matters:** <consequence>
- **Smallest fix:** <one concrete change, not a refactor wishlist>
- **Acceptance check:** <test or inspection that proves the fix>

## Preservation checks

- <Behaviour or invariant that must not regress, with evidence.>

## Cross-references

- <Related unit reports or global findings, if any.>
```

Use stable IDs (`P1-01`, `S3-02`, `A10-03`, ...).

## Evidence standard

- Read the actual source and tests; do not infer from names or docs alone.
- Cite exact lines. A finding with no line evidence is not confirmed.
- Distinguish a confirmed defect from a maintenance opportunity and from an unverified risk.
- Do not invent findings to fill a category. Clean modules are valuable results.
- For cross-cutting issues, report local evidence in your unit and mark it `cross-cutting`; the coordinator consolidates it.
- For tests, judge whether they test the claimed behaviour at the right boundary, not whether they use domain entities.

## Specific checks for axis 5

Search within your scope for, and reason about:

- auth checks that fail open, trust caller-supplied state, or skip a check under a feature/platform/test cfg;
- secret values reaching `Debug`, `Display`, `Serialize`, logs, error text, or response bodies;
- non-constant-time comparison of tokens, digests, MACs or passphrases;
- TLS verification bypass, ambient proxy use, redirects with credentials, hostname checks, pinned-root handling;
- path traversal, symlink races, TOCTOU, unsafe temp files, permissions, umask, owner checks;
- unbounded reads/allocation, decompression bombs, length prefixes trusted before validation, integer overflow;
- blocking filesystem/scrypt/TPM work on the async runtime; locks held across `.await`; deadlocks;
- needless full-body buffering or cloning in streamed request/response paths;
- `#[allow(...)]` escapes and `cfg(test-support)` code reachable in release;
- shelling out, environment-variable trust, hard-coded endpoints or credentials, hidden network calls;
- panics or `unwrap`/`expect` on hostile input outside tests.

Do not report a theoretical issue as confirmed without tracing the path.

## Prior global findings to re-validate

The coordinator will re-check these; note local evidence if your unit touches them:

- `design/implementation-specification.md` still says Apache-2.0 while the workspace is MPL-2.0.
- README TPM status wording may lag dated release-check evidence in `design/tpm-unlock.md` and `design/tpm-approval-signer.md`.
- The implementation structure table lists four crates; the workspace has six.
- `Cargo.lock` contains two generations each of `rand`, `rand_core` and `getrandom`.
- `design/known_issues.md` records a detached config-check lifetime issue.

## Return summary

When done, return only:

```text
UNIT: <id>
FILES: <report path> ; <remediation path>
SCORES: DDD x, Fit x, Parsimony x, DRY x, Perf/Sec x, Docs x, Design x; overall x.x
TOP: <up to 3 findings, one line each, with severity>
STATUS: complete | blocked (<reason>)
```
