# Validation log

- Date: 2026-11-28
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Working tree at start: clean (`git status --short` empty)
- All commands were run from `/home/code/projects/iron-vault`.

## Commands that passed

| Check | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | exit 0, no output |
| Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0; all six crates checked, no warnings |
| Workspace tests | `cargo test --workspace --locked` | exit 0; 3,501 passed, 0 failed, 22 ignored in the default-feature run; doctests passed |
| Policy dependency guard | `python3 scripts/check-policy-deps.py` | exit 0 |
| SPDX headers | `scripts/check-spdx.sh` | exit 0 |
| Site/README version | `scripts/check-site-version.sh` | exit 0 |
| Rustdoc | `cargo doc --workspace --no-deps` | exit 0, generated docs, **3 warnings** (recorded below) |

The workspace test run exercises the default-feature build. TPM tests requiring the `tpm` feature and `swtpm`, the `dev-mode`/`container` profile suites, packaging scripts that need systemd or root-owned paths, and real-provider release checks were not run. Their absence is a validation limitation, not a pass.

## Rustdoc warnings

`cargo doc --workspace --no-deps` reported three warnings in `iron-vault`:

1. `crates/iron-vault/src/admin/revocation.rs:10` — public documentation links to private item `not_serving`.
2. `crates/iron-vault/src/service_context.rs:767` — unresolved link to `Self::with_clock`.
3. `crates/iron-vault/src/upstream/client.rs:11` — redundant explicit link target.

These are low-severity documentation defects; they are also a project-wide finding (P-18).

## Static scans

Counts are workspace-wide and include tests:

| Pattern | Count | Note |
|---|---:|---|
| `unwrap(` | 4,960 | Clippy denies `unwrap_used` outside tests; the count is test-inclusive. |
| `expect(` | 162 | Test-inclusive. |
| `panic!(` | 328 | Test-inclusive. |
| `unsafe` | 27 | All occurrences are comments/docs or test text; no production `unsafe` block. Workspace lint forbids unsafe. |
| `#[allow(` | 10 | Narrow, documented test/FFI-adjacent exceptions; no broad crate-level allow. |
| `TODO`/`FIXME`/`XXX`/`HACK` | 1 | A quoted upstream `hpack` comment in a test harness. |
| `Command::new` in `src/` | 1 | Inside an inline test in `cli/import.rs`; no production process spawning. |
| `env::var` in `src/` | 5 | `main.rs` journal stream, `deployment.rs`, `socket_activation.rs`, and two test-blessing variables in `cli/reference.rs`/`man_page.rs`; all documented. |
| `HashMap` | 0 | No hash-map iteration-order risk in persisted or wire output. |
| Test functions | 3,475 | `#[test]`, `#[tokio::test]`, `proptest!` and equivalent. |
| `#[ignore]` attributes | 36 | Mostly TPM/swtpm and real-helper tests. The default-feature run reports 22 ignored because some TPM test binaries are not compiled without the `tpm` feature. |

## Dependency duplicates

`cargo tree -d --locked` reports two generations each of `rand`, `rand_core` and `getrandom`, plus duplicated `base64`, `block-buffer`, `digest` and `sha2` trees.

- `rand 0.8.8` ← `age`/`age-core`; `rand 0.10.3` ← dev-only `proptest`.
- `rand_core 0.6.4` ← direct workspace and RustCrypto/age; `rand_core 0.10.1` ← `chacha20`/proptest (dev only).
- `getrandom 0.2.17` ← `rand_core 0.6.4` and `ring`; `getrandom 0.4.3` ← store, `uuid`, `tss-esapi` (with `tpm`) and proptest's rand.
- `base64 0.22.1` ← age/age-core/reqwest; `0.23.1` ← hyper-util/pem/kinds/policy.

No weak random source was demonstrated. The production split follows upstream constraints; the `0.10` generation is test-only today. See project finding P-04.

## Test-suite limitations

- TPM helper tests (`iron-vault-tpm-signer --features tpm`, `tests/swtpm.rs`) were not run because the environment was not prepared with `swtpm`/TPM tools.
- The ignored real-helper and migration-TPM tests in `iron-vault` were not run.
- The `dev-mode` and `container` feature suites were not run separately; the default workspace build and clippy did pass.
- `cargo test` exercises the unit/integration suites but is not a substitute for the v0/v1 acceptance checks listed in `design/v0-acceptance.md` and `design/v1-acceptance.md`.
- No `cargo audit`, third-party source audit, fuzzing campaign, or real-provider test was performed.

## Repository integrity

- No source, test, Cargo manifest, design document, book page, script or `.kanban/` file was modified by the review.
- The only new files are under `reviews/deepseek-v4-1-flash-1017/`.
