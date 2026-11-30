# Validation evidence and limits

Before the user restricted writes to the report folder, `cargo test --workspace --locked --offline` completed: **3,501 passed, 0 failed, 22 ignored**, across 34 reported test suites, including doc tests. The saved log is `/tmp/iron-vault-review-tests.log`. This includes shared helper tests compiled into multiple binaries, not 3,501 distinct requirements.

`cargo fmt --all -- --check` passed (empty captured output); `python3 scripts/check-policy-deps.py` passed. These are earlier executions, not reruns. No builds, tests or source changes are performed after the report-only restriction.

Test baseline: `d4ac6625ea71d96449dbe1bd30c0653aaf2d96c5`. Final review baseline: `9c32432cc1203f02f510502f6be3305126d62264`. A read-only diff of `crates`, `Cargo.toml`, `Cargo.lock`, `README.md` and `design` between these commits is empty. The prior test evidence applies to unchanged source.

Scope: 597 Rust files, 164,897 lines including tests. Application 370 files/104,547 lines; policy 73/18,979; store 117/35,787; kinds 19/3,516; TPM protocol 8/907; TPM signer 10/1,161. Inline modules are included with containing files. No Rust files outside crates were found in the initial search.

Not freshly executed: development/container feature suites, TPM-feature/hardware tests, provider OAuth interoperability, deployment/reboot/power-loss checks, fuzzing, or performance benchmarks. No third-party source or online vulnerability audit was performed. Static review cannot prove absence of backdoors or establish malicious intent. Existing CI and dated hardware results are contextual evidence, not new executions. Release-gate omissions are distinguished from defects.

The command sandbox fails with `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted`; authorized reads use escalation. Usage-limit interruptions prevented prior agents from finishing; final reports must not count placeholder drafts as completed review.
