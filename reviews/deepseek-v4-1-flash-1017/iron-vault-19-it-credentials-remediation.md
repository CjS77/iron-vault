# IT2 — remediation guide

## Scope

The credential, import and record-change integration tests: `crates/iron-vault/tests/credentials/**` (`add`, `add/oauth_client`, `approval_release`, `caller_token`, `config_approve`, `credential_commands`, `damaged_neighbours`, `login`, `login_again`, `oauth_route`, `peer_accounts`, `replace`, `revocation`, `rm`), plus `tests/import_linux.rs`, `tests/record_upgrade_linux.rs`, `tests/recipient_add_recovery_linux.rs`, `tests/vault_change_linux.rs` and `tests/config_check_cli.rs`. Behaviour covered: `add`/`login`/`replace`/`rm` end to end, owner presence, approval and replacement of the published config, OAuth client enrollment and refresh, revocation, damaged-neighbour writes, record upgrade, recipient rotation, migration import and its CLI copy, and the offline config check.

## Findings

### IT2-01 — The power-cut matrix uses the state under test as its own oracle

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Fit for purpose / Design intent
- **Evidence:** [approval_release.rs](../../crates/iron-vault/tests/credentials/approval_release.rs#L552), [approval_release.rs](../../crates/iron-vault/tests/credentials/approval_release.rs#L563), [approval_release.rs](../../crates/iron-vault/tests/credentials/approval_release.rs#L355), [config-approval.md](../../design/config-approval.md#L411), [config-approval.md](../../design/config-approval.md#L417), [config-approval.md](../../design/config-approval.md#L431)
- **What happens:** `power_cut_table` computes the expected restart with `Restarted::expected(surviving.committed, surviving.row)` from the values it just read, and checks the next approval against `surviving.highest_reserved + 1`. `surviving` reads `highest_reserved` from the surviving approval state ([approval_release.rs:380](../../crates/iron-vault/tests/credentials/approval_release.rs#L380)). The design's per-cut "Surviving approval C" and "Recovery row" values, including "v1, version 2 reserved" for cuts after the reservation fsync and "v2" after the commit, are printed but never compared with the expected value for that cut and crash variant; the printed `answered` column is likewise unasserted. A transaction that commits later than step 5, or a state write that loses the durable reservation, produces a different `highest_reserved`/`committed` but still a self-consistent restart, so the test passes.
- **Why it matters:** this is the integration-level release check for approval ordering and counter reuse. Allowing a late commit or a lost reservation to pass leaves the "never activate an uncommitted version" and "a signed version is never signed again" guarantees unprotected at this boundary, even though the table is the documented oracle.
- **Smallest fix:** derive the expected values from `cut` and `crash`, not from the observed state. Assert `committed` (v1 before the commit, v2 after it when the commit rename was kept and its directory fsync is covered), `row`, `highest_reserved` (2 once the reservation's directory fsync is in the ran calls) and `next` (3 for those rows) against the design's table. At minimum, assert `highest_reserved >= 2` and `next == 3` for cuts after the reservation fsync, and `committed == 2` for cuts after the commit's directory fsync unless the unsynced commit rename is one of the `lose` variants.
- **Acceptance check:** inject a deliberate late commit (move the commit rename after the design's step 5) and a deliberate loss of the reservation; both must fail the power-cut tests. A clean run must still print the same table.

### IT2-02 — The revocation "old client" assertion cannot tell the two clients apart

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Fit for purpose / Design intent
- **Evidence:** [login.rs](../../crates/iron-vault/tests/credentials/login.rs#L186), [revocation.rs](../../crates/iron-vault/tests/credentials/revocation.rs#L103), [revocation.rs](../../crates/iron-vault/tests/credentials/revocation.rs#L270), [oauth.md](../../design/oauth.md#L327)
- **What happens:** every `enroll` call seals `CLIENT_ID` and `CLIENT_SECRET` from `login.rs`, so `google_client` and `google_other` are indistinguishable at the provider. `assert_revoked_token` checks `client_id` and `client_secret` against those same shared constants. A bug that revokes the old grant with the **new** client record's credentials produces the same request and passes.
- **Why it matters:** the design says the old grant is revoked with the old client. Using the new client's record may revoke nothing (or the wrong grant), and the test named for that rule gives false assurance.
- **Smallest fix:** give `enroll` client ID and secret parameters (or add a second helper); enroll `google_other` with distinct values; make `assert_revoked_token` take the expected client ID and secret, and pass the old client's values in this test.
- **Acceptance check:** a deliberate implementation that revokes with `google_other`'s credentials fails `a_login_through_another_client_revokes_the_old_grant_with_the_old_client`.

### IT2-03 — A refused widening login is not checked to leave the record unchanged

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Fit for purpose / Design intent
- **Evidence:** [login_again.rs](../../crates/iron-vault/tests/credentials/login_again.rs#L138), [login_again.rs](../../crates/iron-vault/tests/credentials/login_again.rs#L159), [login_again.rs](../../crates/iron-vault/tests/credentials/login_again.rs#L199), [login_again.rs](../../crates/iron-vault/tests/credentials/login_again.rs#L233), [revocation.rs](../../crates/iron-vault/tests/credentials/revocation.rs#L330), [oauth.md](../../design/oauth.md#L323)
- **What happens:** `another_account_without_owner_presence_leaves_the_record_as_it_was` covers only a changed account. The added-scope, added-origin and changed-client success tests check the widened record, but there is no refused-presence variant for any of them. `the_same_account_through_the_same_client_is_never_revoked` refuses a widened login and checks only the absence of revocation; it never compares the record's scopes, origins or client with the values before the refusal.
- **Why it matters:** the design's step 6 says "If presence fails, the exchange ends and the record is left as it was." A regression that writes the widened record despite the wrong passphrase would pass the suite, and the change would be exactly the account/scope/origin widening that owner presence is meant to gate.
- **Smallest fix:** capture the record before each widening attempt (ID, scopes, origins, client) and assert the same record after the wrong-passphrase exchange for the added-scope, added-origin and changed-client cases. A shared helper such as `assert_record_unchanged` keeps this small.
- **Acceptance check:** an implementation that writes the widened record before returning `ApprovalDenied` fails each of the three refusal cases.

### IT2-04 — AccountTaken does not assert the new grant is left unrevoked

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose / Design intent
- **Evidence:** [login.rs](../../crates/iron-vault/tests/credentials/login.rs#L697), [oauth.md](../../design/oauth.md#L329), [revocation.rs](../../crates/iron-vault/tests/credentials/revocation.rs#L356)
- **What happens:** `an_account_another_record_holds_with_the_same_client_is_refused` checks the error, the untouched holder record and the refusal event, but never `provider.revocations()`. The design's step 7 says a login that ends after redemption revokes its new grant only when no account record holds that account with that client; this is precisely the "a record holds it" case. `revocation.rs` covers only the AccountMismatch variant of "no revocation".
- **Why it matters:** if the service revokes the new grant when another record already holds it, it can revoke the live grant the existing record is using. The refusal test would still pass.
- **Smallest fix:** in the AccountTaken test, assert `provider.revocations().is_empty()` and no `credential.revoked` event for the credential.
- **Acceptance check:** an implementation that calls the provider's revocation endpoint in the AccountTaken path fails the test.

### IT2-05 — The PKCE challenge is never tied to the verifier end to end

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent / Documentation
- **Evidence:** [login.rs](../../crates/iron-vault/tests/credentials/login.rs#L440), [login.rs](../../crates/iron-vault/tests/credentials/login.rs#L115), [login.rs](../../crates/iron-vault/tests/credentials/login.rs#L382), [v1-acceptance.md](../../design/v1-acceptance.md#L29)
- **What happens:** the consent URL assertions cover the authorise endpoint prefix and `client_id`; the token body assertions cover the code, client secret and grant type. `provider.verifier()` exists only to ensure the verifier does not leak. No test checks that the consent URL carries `code_challenge_method=S256` and a `code_challenge` equal to S256 of the verifier sent in the token request.
- **Why it matters:** v1 acceptance names `google_signs_in_by_its_id_token_and_writes_the_account_record` as the test that shows "code redemption with the service's verifier". A broken or unrelated challenge/verifier pair would pass the integration suite; a real provider would reject it, but the mock does not enforce PKCE.
- **Smallest fix:** read `code_challenge` and `code_challenge_method` from the consent URL and `code_verifier` from the token request, and assert `S256(verifier) == challenge` and the method is `S256` (plus the challenge is 43 characters, base64url without padding).
- **Acceptance check:** a deliberate implementation that sends a challenge unrelated to the verifier fails the login test.

### IT2-06 — `replace` lacks end-to-end SlotMismatch, VaultWriteFailed and CommittedNotActive

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [replace.rs](../../crates/iron-vault/tests/credentials/replace.rs#L104), [replace.rs](../../crates/iron-vault/tests/credentials/replace.rs#L160), [replace.rs](../../crates/iron-vault/tests/credentials/replace.rs#L291), [credential-commands.md](../../design/credential-commands.md#L102)
- **What happens:** `replace.rs` covers a same-kind success, an origin that drops a route's upstream, a damaged-record repair, a wrong passphrase, a lock at the secret prompt and a dropped CLI. It never replaces a header-slot credential with a Basic kind (the `SlotMismatch` refusal the design names), never injects a failed record/manifest write, and never breaks the config so the post-write check answers `CommittedNotActive`.
- **Why it matters:** the vault change check's slot rule and the write/check refusals are distinct branches; without an end-to-end case a regression can make `replace` accept a kind the route cannot use, or report success when the service stopped serving.
- **Smallest fix:** add (a) a replace of `fx_key` as `CredentialKind::Basic` against the fixture's `X-Api-Key` route, asserting `CredentialInUse` naming the slot rule before any prompt; (b) the `FailingFs` helper in `add.rs` (moved to `common` if IT2-08 is taken) with a record-rename and manifest-rename failure, asserting `VaultWriteFailed` and an unchanged manifest; (c) a broken published config, asserting `CommittedNotActive` and that the new record is durable.
- **Acceptance check:** each new case fails against an implementation that drops the corresponding check.

### IT2-07 — `every_ending_but_success_leaves_no_copy` does not assert which ending happened

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [import_linux.rs](../../crates/iron-vault/tests/import_linux.rs#L864)
- **What happens:** the four cases (wrong export passphrase, invalid bundle, declined recovery-key confirmation, cancelled vault passphrase) assert only a nonzero exit, no `.config.toml` copy and only lock files. A CLI that fails before it sends anything, or that maps every refusal to a generic error, would satisfy all four.
- **Why it matters:** the test is named for the ending, but it proves only cleanup; a regression in the CLI's refusal text or in the service's cancellation handling would pass.
- **Smallest fix:** assert each case's stderr contains its ending (for example `import denied`, `bundle invalid`, `declined`, `cancelled`), or assert the service's corresponding `migration.import-refused`/refusal event and reason. Keep the no-copy check as the second half.
- **Acceptance check:** a CLI that exits nonzero before contacting the service fails all four cases.

### IT2-08 — `credentials/add.rs` duplicates the common approval fixture

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [add.rs](../../crates/iron-vault/tests/credentials/add.rs#L73), [add.rs](../../crates/iron-vault/tests/credentials/add.rs#L103), [add.rs](../../crates/iron-vault/tests/credentials/add.rs#L117), [add.rs](../../crates/iron-vault/tests/credentials/add.rs#L202), [approval_harness.rs](../../crates/iron-vault/tests/common/approval_harness.rs#L78), [approval_harness.rs](../../crates/iron-vault/tests/common/approval_harness.rs#L108), [approval_harness.rs](../../crates/iron-vault/tests/common/approval_harness.rs#L173), [approval_harness.rs](../../crates/iron-vault/tests/common/approval_harness.rs#L282)
- **What happens:** `add.rs` defines its own `Fixture` (mkdir, vault creation, approver key, base approval, multi-route config, service start, ready, manifest/record readers) and its own `identity`/`approval_passphrase` helpers, duplicating about 200 lines of the shared harness. The local fixture also differs: it uses `/dev/null` for accounts and has no peer-account or network setup.
- **Why it matters:** two fixtures drift; a change to vault creation or service start must be made twice, and the `add` tests can pass with a different harness shape from the rest of the credential suite.
- **Smallest fix:** extend `common::approval_harness::Fixture` with a multi-route config helper (or add one small free helper that builds a config from `(route, credential)` pairs) and use the common fixture in `add.rs`; keep only `record`/`record_files` helpers if they are not broadly useful.
- **Acceptance check:** `add.rs` no longer defines `Fixture`, `create_vault`, `approve_through_store` or `start_with`; the suite still passes.

### IT2-09 — The CLI config check tests do not exercise semantic validation or the size limit through the binary

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [config_check_cli.rs](../../crates/iron-vault/tests/config_check_cli.rs#L45), [config_check/tests.rs](../../crates/iron-vault/src/cli/config_check/tests.rs#L62), [config_check/tests.rs](../../crates/iron-vault/src/cli/config_check/tests.rs#L88)
- **What happens:** the process-level tests cover a TOML parse error (exit 1) and a missing file (exit 2). `invalid_text`'s `Validation` branch (the per-failure bullet list) and the over-limit `Unreadable` message/exit are tested only by `check_file`/`check_bytes` unit tests, not through `iron-vault config check`. The `Validation` branch has distinct formatting; a regression in the binary's printing or in the wiring of `validate_config` would not be caught.
- **Why it matters:** the CLI is the owner-facing form of the check; the process exit code and stderr are the contract the specification names.
- **Smallest fix:** add two `#[test]` cases to `config_check_cli.rs`: a semantically invalid config (for example a caller naming an undefined listener) asserting exit 1 and each failure on stderr; and a file one byte over `MAX_CONFIG_LEN` asserting exit 2 and "longer than" without the marker.
- **Acceptance check:** a binary that parses but does not validate, or that exits 1 for an oversized file, fails.

### IT2-10 — The unit assumes a non-root test user without skipping

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose (environment gating)
- **Evidence:** [caller_token.rs](../../crates/iron-vault/tests/credentials/caller_token.rs#L131), [import_linux.rs](../../crates/iron-vault/tests/import_linux.rs#L674), [admin_socket.rs](../../crates/iron-vault/tests/lifecycle/admin_socket.rs#L307)
- **What happens:** `caller_token.rs`'s peer-refusal case relies on the test process not being root (protected installs accept root), and `import_linux.rs`'s write-step failure relies on a `0o500` directory refusing the test process, which root bypasses. Other integration suites skip as root; these tests do not.
- **Why it matters:** the suite is Linux-gated but not root-safe; containers and some CI runners execute as root, where these cases fail for environmental reasons rather than a product defect.
- **Smallest fix:** guard the root-dependent cases the way `lifecycle/admin_socket.rs` does (`if invoking_user().unwrap().uid == 0 { eprintln!("skipped: running as root"); return; }`), or choose a failure that root cannot bypass for the import test.
- **Acceptance check:** running the two binaries as root skips (or still passes) rather than failing.

## Preservation checks

- Keep the exact prompt sequences, labels and error codes in `add`, `replace`, `rm` and `config approve`: [add.rs](../../crates/iron-vault/tests/credentials/add.rs#L554), [replace.rs](../../crates/iron-vault/tests/credentials/replace.rs#L122), [rm.rs](../../crates/iron-vault/tests/credentials/rm.rs#L91), [config_approve.rs](../../crates/iron-vault/tests/credentials/config_approve.rs#L61).
- Keep the secret scans that cover argv, stdout, stderr, the service log, `list` and `status`: [credential_commands.rs](../../crates/iron-vault/tests/credentials/credential_commands.rs#L134), [login.rs](../../crates/iron-vault/tests/credentials/login.rs#L382), [oauth_route.rs](../../crates/iron-vault/tests/credentials/oauth_route.rs#L170), [import_linux.rs](../../crates/iron-vault/tests/import_linux.rs#L252).
- Keep the byte-identical neighbour assertions and the damaged-record repair/remove cases: [damaged_neighbours.rs](../../crates/iron-vault/tests/credentials/damaged_neighbours.rs#L205), [damaged_neighbours.rs](../../crates/iron-vault/tests/credentials/damaged_neighbours.rs#L227).
- Keep the import config-copy mode `0600` and the replaced-bundle no-copy case: [import_linux.rs](../../crates/iron-vault/tests/import_linux.rs#L805), [import_linux.rs](../../crates/iron-vault/tests/import_linux.rs#L900).
- Keep the aborted-after-commit checks that still settle in Ready: [config_approve.rs](../../crates/iron-vault/tests/credentials/config_approve.rs#L541), [vault_change_linux.rs](../../crates/iron-vault/tests/vault_change_linux.rs#L296).
- Keep the approval-counter cases after restart, failure and approver rotation: [approval_release.rs](../../crates/iron-vault/tests/credentials/approval_release.rs#L120), [approval_release.rs](../../crates/iron-vault/tests/credentials/approval_release.rs#L178), [approval_release.rs](../../crates/iron-vault/tests/credentials/approval_release.rs#L204).
- Keep the client-record-in-use and needs-login references: [login_again.rs](../../crates/iron-vault/tests/credentials/login_again.rs#L313), [login_again.rs](../../crates/iron-vault/tests/credentials/login_again.rs#L341).

## Cross-references

- A3, `iron-vault-03-admin-credential-commands.md`: already records the missing `replace` refusal mappings and the login race; IT2-06 and IT2-03 add test-local evidence.
- A14, `iron-vault-14-config-check-vault-change.md`: the vault-change summary and status gaps; the tests here pin the summary only indirectly.
- Store-04, `store-04-approval-transaction-signers.md`: the store's own power-loss transaction tests; IT2-01 is the integration-level counterpart and should not be assumed to cover the same oracle.
- IT3, `iron-vault-20-it-lifecycle.md`: the import crash matrix, trusted host-unlock enrollment and full migration records/counters/recovery cases live there; `import_linux.rs` covers the import states, deadlines, CLI copy and refusals.
- K2, `kinds-02-oauth.md`: the PKCE derivation and `id_token` claim checks are unit-tested there; IT2-05 asks for the end-to-end link.
