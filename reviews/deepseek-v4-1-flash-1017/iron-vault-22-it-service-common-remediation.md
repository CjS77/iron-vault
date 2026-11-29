# IT5 — remediation guide

## Scope

The service, logging and common test harnesses: `crates/iron-vault/tests/service/**`, `crates/iron-vault/tests/logging/**`, `crates/iron-vault/tests/common/**`, `crates/iron-vault/tests/service_context_linux.rs` and `crates/iron-vault/tests/hostile_log_file_linux.rs`. The findings concern test validity, isolation, cleanup and the guards that keep runnable release evidence from silently disappearing. They do not require production changes.

## Findings

### IT5-01 — `assert_response` ignores `Lock.persisted`

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [admin_response.rs](../../crates/iron-vault/tests/common/admin_response.rs#L13), [service_context_linux.rs](../../crates/iron-vault/tests/service_context_linux.rs#L1301), [service_context_linux.rs](../../crates/iron-vault/tests/service_context_linux.rs#L1385), [service_context_linux.rs](../../crates/iron-vault/tests/service_context_linux.rs#L2230)
- **What happens:** The helper's `Lock` arm destructures only `cleared` and discards `persisted` with `..`. The service-context lock tests pass an expected `AdminResponse::Lock { cleared: true, persisted: true }` to this helper, so a response that says `persisted: false` passes all of them. The helper's own documentation says the same variant with the same fields is compared. The underlying `LockResult` is checked directly in `host_unlock_linux.rs`, but this unit's admin-response tests are the place the protocol mapping should be checked.
- **Why it matters:** `persisted` is how the owner learns whether the lock file was written and the next start will stay Locked. A regression in the handler's mapping from `LockResult` to the admin response would not be caught here; the CLI's separate warning test uses a scripted `Lock` response rather than a real service.
- **Smallest fix:** Compare both fields in the `Lock` arm, and add a test that an expected `{cleared: true, persisted: true}` and an actual `{cleared: true, persisted: false}` are rejected. Prefer explicit field patterns over `..` throughout the helper.
- **Acceptance check:** `cargo test -p iron-vault --test service` covers the helper's mismatch test and the real lock test asserts both fields; temporarily flipping the service's `persisted` value makes the real test fail.

### IT5-02 — `iv-act` temporary directories collide in the `service` test binary

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [socket_activation.rs](../../crates/iron-vault/tests/service/socket_activation.rs#L31), [socket_activation_e2e.rs](../../crates/iron-vault/tests/service/socket_activation_e2e.rs#L59), [socket_activation_e2e.rs](../../crates/iron-vault/tests/service/socket_activation_e2e.rs#L64)
- **What happens:** Both modules create a directory named `iv-act-<process-id>-<counter>` under `std::env::temp_dir()`, each from its own module-local `AtomicU32` starting at zero. Under `cargo test --features dev-mode` both modules are in the same `service` binary, so `socket_activation::Dir::new` and `socket_activation_e2e::Install::new` can select the same path. Each removes the directory first and recreates it; the e2e runtime directory is the one systemd-socket-activate and the service use for the admin socket.
- **Why it matters:** Parallel test execution can delete another test's live Unix sockets and config/state tree, producing nondeterministic failures that look like socket-activation or service-startup defects. The failure depends on scheduling, so it is especially costly to diagnose.
- **Smallest fix:** Give each module its own prefix, such as `iv-act-sa-...` and `iv-act-e2e-...`, or move the allocator into `common` so all callers share one counter and one prefix convention.
- **Acceptance check:** Assert the two name generators cannot produce the same string; run the dev-mode `service` suite repeatedly with `--test-threads` greater than one and confirm no directory is removed while a peer test is using it.

### IT5-03 — Trusted-path refusal tests depend on the host's `/tmp`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [trusted_path.rs](../../crates/iron-vault/tests/service/trusted_path.rs#L4), [trusted_path.rs](../../crates/iron-vault/tests/service/trusted_path.rs#L33), [trusted_path.rs](../../crates/iron-vault/tests/service/trusted_path.rs#L136), [trusted_path.rs](../../crates/iron-vault/tests/service/trusted_path.rs#L285)
- **What happens:** `Tree::new` builds its tree under `std::env::temp_dir()`, and the refusal tests expect a root-owned sticky ancestor (`SharedStickyAncestor`). `privatize_shared_ancestors` only rewrites such an ancestor. If `TMPDIR` points at a private directory, the state-directory refusal test fails and `the_report_lists_every_path_in_a_fixed_order` sees the config directory pass instead of being refused.
- **Why it matters:** The tests are correct on a default Linux `/tmp` but fail for developers or CI configurations that set `TMPDIR` to a build-private directory. A failure here looks like a trusted-path regression.
- **Smallest fix:** At tree creation, check that the temp directory's chain contains a root-owned sticky ancestor and skip with an explicit `eprintln!("skipped: ...")` when it does not, or build the refusal case from a synthetic chain whose shared ancestor is known. Keep the real-path tests for the cases whose rules accept `/tmp`.
- **Acceptance check:** Run the file with `TMPDIR` set to a private `0700` directory; it either skips the two `/tmp`-dependent cases or passes without a misleading refusal assertion.

### IT5-04 — Service tests race a free port selected by `next_free_port`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [service_context_linux.rs](../../crates/iron-vault/tests/service_context_linux.rs#L617), [service_context_linux.rs](../../crates/iron-vault/tests/service_context_linux.rs#L634), [proxy_harness.rs](../../crates/iron-vault/tests/common/proxy_harness.rs#L194), [proxy_harness.rs](../../crates/iron-vault/tests/common/proxy_harness.rs#L384)
- **What happens:** `a_listener_the_signed_config_lacks...` and `a_verified_listener_the_provisional_set_lacked...` call `next_free_port`, which binds and closes a port, then hand the number to a config and expect the service to bind it later. The proxy harness already knows this race and retries on `AddrInUse`; these service tests do not. Parallel tests or another process can take the port first.
- **Why it matters:** The first test then fails its `listener_names`/serving assertion, and the second fails to reach the new listener. The failure is incidental and intermittent.
- **Smallest fix:** Use a held `TcpListener` passed through `PassedSockets` where the test does not need the service itself to bind, and for the provisional-binding test either use a Unix socket path in the private fixture or retry the whole setup with a fresh port on a listener-open failure.
- **Acceptance check:** With a competing test holding the selected port, the test fails predictably before the assertion rather than misreporting the listener behavior, or retries successfully; run the file with high parallelism several times.

### IT5-05 — A timed-out CLI child is left running

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [cli.rs](../../crates/iron-vault/tests/service/cli.rs#L80), [cli.rs](../../crates/iron-vault/tests/service/cli.rs#L903), [hostile_log_file_linux.rs](../../crates/iron-vault/tests/hostile_log_file_linux.rs#L522)
- **What happens:** `run_cli_with_input` wraps a `spawn_blocking` task in a ten-second timeout, but the task owns the `std::process::Child`; dropping the timeout future does not stop the blocking task or the child. `interrupt_init` has the same structure around its wait. `hostile_log_file`'s CLI helper has no timeout at all. A hung CLI can keep an admin socket, state locks or a prompt open for the rest of the test binary.
- **Why it matters:** One hung CLI turns a localized failure into a cascade of lock and address-in-use failures in later tests, and the test harness may wait indefinitely.
- **Smallest fix:** Give each spawned child a guard that kills and reaps it on drop, and make the timeout path signal that guard; or use a process API with kill-on-drop (which may need the `process` feature enabled for tests). Add a bounded wait to the hostile-log CLI helper.
- **Acceptance check:** A deliberately sleeping child is killed and reaped when the timeout expires, and the test returns a normal failure rather than leaving the process alive.

### IT5-06 — No test for a log destination equal to the state or config directory

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [log_destination_reserved.rs](../../crates/iron-vault/tests/logging/log_destination_reserved.rs#L2), [log_destination_reserved.rs](../../crates/iron-vault/tests/logging/log_destination_reserved.rs#L20), [log_destination_reserved.rs](../../crates/iron-vault/tests/logging/log_destination_reserved.rs#L47)
- **What happens:** The test covers a directory inside the state directory, the config directory itself as a directory destination, and symlinks to each. It never uses the state directory as the destination, even though the pre-check is required to refuse both equality and containment.
- **Why it matters:** A log file written into the state directory is a foreign file that makes unlock refuse, and a log destination beside `config.toml` is the case the rule exists to prevent. A regression that checks descendants but not equality would keep this suite green.
- **Smallest fix:** Add `destination = "<fixture>/state"` and `destination = "<fixture>/etc"` cases to the existing loop, expecting `ConfigInvalid` and an unchanged version.
- **Acceptance check:** Removing the equality branch from the pre-check makes the new cases fail while the existing cases still pass.

### IT5-07 — Package-unit test permits unexpected `[Service]` directives

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [package_units.rs](../../crates/iron-vault/tests/service/package_units.rs#L46), [package_units.rs](../../crates/iron-vault/tests/service/package_units.rs#L53), [package_units.rs](../../crates/iron-vault/tests/service/package_units.rs#L96)
- **What happens:** `assert_directives` checks that each listed key appears exactly once with the listed value. Two negative tests reject TPM and environment directives. There is no allowlist for the rest of the section, so an added `SupplementaryGroups=`, `AmbientCapabilities=`, `ExecStartPre=` or a second sandbox-relevant directive not in the negative lists passes.
- **Why it matters:** The unit is the deployment's sandbox. The test's doc says dropping a required directive fails CI, but an added weakening directive is the other way that protection can regress.
- **Smallest fix:** Parse every key in `[Service]` and assert the set equals the documented allowlist (`Type`, `ExecStart`, `ExecReload`, the account, restart, limits, logging, sandbox and `WantedBy`-relevant directives), then keep the exact-value checks.
- **Acceptance check:** A copy of the unit with `SupplementaryGroups=wheel` added fails the test; the shipped unit passes.

### IT5-08 — The acceptance index does not require the named `fn` to be a test

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [acceptance_index.rs](../../crates/iron-vault/tests/service/acceptance_index.rs#L30), [acceptance_index.rs](../../crates/iron-vault/tests/service/acceptance_index.rs#L45), [acceptance_index.rs](../../crates/iron-vault/tests/service/acceptance_index.rs#L50)
- **What happens:** `broken` reads the referenced file and searches for `fn <name>(` or `fn <name><`. A helper, a function behind an unexpected `cfg`, or an `#[ignore]`d test satisfies the reference. The test counts references but does not inspect attributes or compare the index's "Runs where" column.
- **Why it matters:** The index exists so a renamed or deleted test cannot leave the release documentation claiming evidence that no longer runs. A demoted or ignored test defeats the same guard without deleting anything.
- **Smallest fix:** For `path::function` references, locate the surrounding attributes and require `#[test]` or `#[tokio::test]`, and reject `#[ignore]`. If practical, reject a `cfg` that the row's "Runs where" column does not name.
- **Acceptance check:** A reference to a helper function in a participating test file fails the index test; every current v0/v1 reference still passes.

### IT5-09 — Refusal tests can silently assert nothing

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [serve_refusal.rs](../../crates/iron-vault/tests/service/serve_refusal.rs#L110), [serve_refusal.rs](../../crates/iron-vault/tests/service/serve_refusal.rs#L172), [deployment_profile.rs](../../crates/iron-vault/tests/service/deployment_profile.rs#L40)
- **What happens:** `serve_refusal` returns early when the build tree's log directory or binary fails the trusted-path rule, and `a_protected_build_without_the_service_account_names_it` returns when `/etc/passwd` already has the service account. The skips are printed to stderr only in some paths and are not surfaced as skipped tests.
- **Why it matters:** These files are named as release evidence. On a host where the build tree is untrusted, the test is green although no refusal was checked. In the account case, the end-to-end `NotServiceAccount` path is never exercised (the profile unit tests cover it, but the serve binary path does not).
- **Smallest fix:** Route every skip through one helper that prints a stable `skipped:` line and, in CI, fails; for the existing-account case, assert the protected-profile refusal directly or skip explicitly. Ensure the CI environment is required for the v0 evidence run.
- **Acceptance check:** With a deliberately untrusted build tree, the suite reports a visible skip (or fails under CI) rather than a bare pass; with an account present, the test either exercises the non-service-account refusal or reports a skip.

### IT5-10 — Captured-log writer is duplicated

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [approval_harness.rs](../../crates/iron-vault/tests/common/approval_harness.rs#L478), [service_context_linux.rs](../../crates/iron-vault/tests/service_context_linux.rs#L466)
- **What happens:** Both files define a `Captured(Arc<Mutex<Vec<u8>>>)`, implement `io::Write` and `MakeWriter`, and parse `text`/`events` line by line. Their event filters differ: one requires the audit target and adds lock-transition helpers, the other filters only by event and adds passphrase assertions.
- **Why it matters:** A logging-format or escaping change, or a partial-line handling change, has to be made in both places. The two copies already differ in whether the target is checked.
- **Smallest fix:** Move one `CapturedLog` type into `common`, with a method for audit events and helpers for transitions and passphrases; keep the thin module-specific wrappers.
- **Acceptance check:** Only one `impl io::Write for ...` remains for captured JSON logs, and both test binaries use it.

### IT5-11 — The redaction scanner's argument finder counts parentheses in strings

- **Severity:** low
- **Confidence:** likely
- **Axis:** Fit for purpose
- **Evidence:** [log_error_redaction.rs](../../crates/iron-vault/tests/logging/log_error_redaction.rs#L95), [log_error_redaction.rs](../../crates/iron-vault/tests/logging/log_error_redaction.rs#L186)
- **What happens:** `argument_len` scans characters and adjusts a depth for every `(` and `)`, including those inside the message string. A macro argument list whose format string contains an unmatched `)` ends the scan early; a formatted error after that parenthesis is not seen. No current log call appears affected, but the backstop's test corpus does not include such a message.
- **Why it matters:** The test is the mechanical guard against `error = %e` in logs. A reformatted or newly added message with punctuation can silently take a call out of its coverage.
- **Smallest fix:** Skip string literals while counting parentheses (handle escapes and raw strings), or use a small tokenizer. Add the case `warn!("bad ): {e}")` to `the_search_sees_a_formatted_error`.
- **Acceptance check:** The new case reports `{e}`; the existing scan still finds every real site and still passes the `kind_label` case.

### IT5-12 — Harness documentation and test naming drift

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [mod.rs](../../crates/iron-vault/tests/common/mod.rs#L2), [admin_response.rs](../../crates/iron-vault/tests/common/admin_response.rs#L7), [cli.rs](../../crates/iron-vault/tests/service/cli.rs#L1193)
- **What happens:** `tests/common/mod.rs` describes the module as upstream-client helpers although it serves approval, lifecycle, signer and service tests. `assert_response` says it compares the same fields but omits `Lock.persisted`. The test named `lock_and_unlock_warn_on_stderr_when_the_owner_lock_file_could_not_be_changed` calls only an unlock case; the lock case is a separate test.
- **Why it matters:** Test documentation is where a future author learns what the harness guarantees. A false guarantee is worse than no comment, and a misleading test name makes a coverage search wrong.
- **Smallest fix:** Update the module doc to describe the shared harness by purpose rather than crate area, fix the `assert_response` sentence with IT5-01, and rename the unlock-only test to say `unlock`.
- **Acceptance check:** A `rg` for the old claims finds only the corrected text, and the test name matches its handler.

## Preservation checks

- **Hostile-log coverage must stay end-to-end.** The test's value is that it exercises the real request server, proxy, admin handlers and CLI paths, including HTTP/2 resets and truncated bodies, and checks plain, base64, URL-safe and percent-encoded forms of every secret ([hostile_log_file_linux.rs](../../crates/iron-vault/tests/hostile_log_file_linux.rs#L214), [hostile_log_file_linux.rs](../../crates/iron-vault/tests/hostile_log_file_linux.rs#L731), [hostile_log_file_linux.rs](../../crates/iron-vault/tests/hostile_log_file_linux.rs#L825)). Do not weaken it into a direct subscriber unit test.
- **Safe-state assertions must stay.** The exact `503` reason bodies, retained provisional listeners, status/ping availability, vault-identity clearing and lock-drain cancellation checks are the observable contract of `service_context` ([service_context_linux.rs](../../crates/iron-vault/tests/service_context_linux.rs#L2089), [service_context_linux.rs](../../crates/iron-vault/tests/service_context_linux.rs#L2216)).
- **Package checks must keep running the real artifacts.** `package_units` reads the shipped unit, `sysusers.d` and `tmpfiles.d` files, and `package_account_check` runs the `postinst` block under `sh` against fixtures and fails closed on unreadable files ([package_units.rs](../../crates/iron-vault/tests/service/package_units.rs#L20), [package_account_check.rs](../../crates/iron-vault/tests/service/package_account_check.rs#L316)). Replacing either with a restated expectation would remove the drift guard.
- **The hardening and socket-activation tests must keep using real kernels and real sockets.** The child-process hardening test and the real `systemd-socket-activate` end-to-end test are the only checks of those properties; keep the child isolation and the process-group cleanup ([hardening.rs](../../crates/iron-vault/tests/service/hardening.rs#L46), [socket_activation_e2e.rs](../../crates/iron-vault/tests/service/socket_activation_e2e.rs#L150)).

## Cross-references

- [`design/known_issues.md`](../../design/known_issues.md) records a detached config check that can outlive the last `Arc<ServiceContext>`. The cancellation tests in this unit keep a live service context while aborting a check ([service_context_linux.rs](../../crates/iron-vault/tests/service_context_linux.rs#L2008)), so they do not reproduce the documented last-Arc window; a regression of that issue would not be caught here.
- Related units: [A5 CLI shell and service startup](iron-vault-05-cli-shell.md), [A8 service context core](iron-vault-08-service-context-core.md), [A16 logging](iron-vault-16-logging.md) and [A17 deployment and platform](iron-vault-17-deployment-platform.md). The package and trusted-path assertions also overlap the v0 acceptance evidence in [v0-acceptance.md](../../design/v0-acceptance.md).
- The logging-destination switch sequence is covered by `log_destination_switch_linux.rs`, outside this unit; IT5-06 is specifically the missing equality case in the pre-check.
