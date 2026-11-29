# A17 — remediation guide

## Scope

`crates/iron-vault/src/lib.rs`, `deployment.rs` (+ tests), `hardening.rs` (+ `hardening/linux.rs`), `trusted_path.rs` (+ tests), `trusted_path_report.rs`, `path_metadata.rs` (+ `path_metadata/linux.rs`), `admin_file.rs` (+ tests), `bundle_file.rs`, `unlock_handoff.rs` (+ tests), `attempt_limit.rs`, `caller_token.rs`, `clock.rs`, `recovery_reminder.rs`, `library_error.rs`, `secret_types_tests.rs`.

## Findings

### A17-01 — `deployment_profile` value list omits `container`

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [audit-logging.md](../../design/audit-logging.md#L121), [deployment.rs](../../crates/iron-vault/src/deployment.rs#L106), [docker-compose.md](../../design/docker-compose.md#L61)
- **What happens:** The shared-field table says `deployment_profile` is "`protected` or `development`". `DeploymentProfile::label` returns `container` for the Container profile, and the Compose design says the field and `status` show `container`.
- **Why it matters:** `deployment_profile` is a published log-schema value; a reader or collector following the audit-logging table would treat a container build as invalid or miss it. The design contradicts itself.
- **Smallest fix:** Change the audit-logging table entry to `` `protected`, `development` or `container` ``.
- **Acceptance check:** `grep -n "deployment_profile" design/audit-logging.md` shows all three values, and the docs build passes.

### A17-02 — `ServicePaths.profile` documented as an owner

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [trusted_path_report.rs](../../crates/iron-vault/src/trusted_path_report.rs#L24)
- **What happens:** The field is `DeploymentProfile`, but its doc says "Who may own the binary", which is the `owner` field's meaning.
- **Why it matters:** A reader could use the profile as the owner, or vice versa; the two fields have different types and rules.
- **Smallest fix:** Replace the comment with "The deployment profile; it chooses the binary's owner rule and whether path cautions apply."
- **Acceptance check:** Doc review; the comment names the profile, not an owner.

### A17-03 — Unsupported-platform documentation promises a development warning that is not implemented

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [path_metadata.rs](../../crates/iron-vault/src/path_metadata.rs#L50), [trusted_path_report.rs](../../crates/iron-vault/src/trusted_path_report.rs#L91)
- **What happens:** `CollectError::Unsupported` is documented as unsafe for Protected and a warning for development, but `TrustedPathReport::refusal` returns any non-exempt failure for every profile, and `serve` refuses to run off Linux. No development warning path exists.
- **Why it matters:** The contract of `path_metadata::collect` is wrong for anyone who builds a development service on another Unix; the reported behaviour is a refusal, not a warning.
- **Smallest fix:** Either document that every profile treats `Unsupported` as a refusal today, or add the documented development branch to `refusal` and a test.
- **Acceptance check:** A `TrustedPathReport` containing an `Unsupported` entry is refused for both `Protected` and `Development`, or the doc no longer claims otherwise.

### A17-04 — The handoff rule refuses a 0700 file the design allows

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [trusted_path.rs](../../crates/iron-vault/src/trusted_path.rs#L591), [trusted_path/tests.rs](../../crates/iron-vault/src/trusted_path/tests.rs#L721), [docker-compose.md](../../design/docker-compose.md#L458)
- **What happens:** `UnlockHandoff` uses `require_mode_within(component, Mode::new(0o600))`, so owner-execute (0700, 0500, etc.) is `ModeTooOpen`. The design's rule is "a regular file, not a symlink, owned by the service account, with no group or other permission bits", which a 0700 file satisfies.
- **Why it matters:** An administrator who provisions a handoff at 0700 per the design gets a Locked service and a refusal message, although no boundary is crossed; the package's own unit uses 0400, so the supported path works.
- **Smallest fix:** If the design is normative, allow owner bits by using `Mode::new(0o700)` and update the one test that expects 0700 to be refused; if the stricter rule is intended, add "and no execute bits" to the design text.
- **Acceptance check:** A handoff file at 0700 either passes, or the design states and tests the execute refusal.

### A17-05 — Handoff check does not compare the opened file with the walked leaf

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [unlock_handoff.rs](../../crates/iron-vault/src/unlock_handoff.rs#L99), [admin_file.rs](../../crates/iron-vault/src/admin_file.rs#L108), [docker-compose.md](../../design/docker-compose.md#L459)
- **What happens:** `read_leaf` opens with `O_NOFOLLOW`, re-runs the `UnlockHandoff` rule over the walked ancestors and the opened leaf, then reads. It never checks that the opened file's device and inode are the walked leaf's. `admin_file::read` does compare them (`matches_walk`), and the design says the handoff is checked "as `admin_file::read` does".
- **Why it matters:** A file swapped between the walk and the open is re-judged, so it must still be a service-owned, 0400/0600 regular file; however, a different compliant file is accepted instead of reported as changed. Only root can replace entries in the root-owned `/run/iron-vault-unlock`, so no non-root boundary is crossed.
- **Smallest fix:** Add the same `FileId` comparison as `admin_file::matches_walk` (and refuse a mismatch as a changed file), or change the design sentence to describe the open-descriptor re-check.
- **Acceptance check:** A unit test swaps one compliant handoff for another between the walk and the open and expects a refusal; or the design is updated and no code change is made.

### A17-06 — Account names are plumbed through the rules but never resolved

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Parsimony
- **Evidence:** [trusted_path.rs](../../crates/iron-vault/src/trusted_path.rs#L93), [trusted_path.rs](../../crates/iron-vault/src/trusted_path.rs#L448), [path_metadata/linux.rs](../../crates/iron-vault/src/path_metadata/linux.rs#L47), [unlock_handoff.rs](../../crates/iron-vault/src/unlock_handoff.rs#L161), [trusted_path_report.rs](../../crates/iron-vault/src/trusted_path_report.rs#L140)
- **What happens:** `PathComponent.owner_name`/`group_name` and `PathCaution.owner_name` exist to let messages name an account, but the Linux collector and the handoff's `opened` both set them to `None`. Only tests supply names; production warnings always use `uid N`/`gid N`.
- **Why it matters:** The name-aware message branches are unreachable in production, and the fields invite a caller to assume names are available.
- **Smallest fix:** Either fill the names in the adapter (from `/etc/passwd`/`/etc/group`, tolerating lookup failure) or remove the fields and the name-rendering branches from `PathCaution`, `Problem::WritableByGroup` and `caution_warning`.
- **Acceptance check:** The caution test shows a real name for a known uid, or the fields are gone and the remaining tests compile.

### A17-07 — The symlink limit is declared twice

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [trusted_path.rs](../../crates/iron-vault/src/trusted_path.rs#L34), [path_metadata.rs](../../crates/iron-vault/src/path_metadata.rs#L24)
- **What happens:** `MAX_SYMLINK_DEPTH` bounds nesting in the rule walk and `MAX_SYMLINK_HOPS` bounds the adapter's total count; both are 40 with separate comments and different counting rules.
- **Why it matters:** A future change to one (for example, following a new kernel limit or adding a stricter rule cap) silently disagrees with the other, and the 40/41 boundary tests pin only the current pair.
- **Smallest fix:** Keep one public constant (the adapter's hop limit, since the kernel limit is the source) and have the rule import it, or make the rule's constant refer to the adapter's.
- **Acceptance check:** A single declaration is cited by both modules; the 40-nested and 41-nested tests still pass.

### A17-08 — Rule and deployment modules form a cycle, and `ServicePaths` lives in the report module

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DDD architecture
- **Evidence:** [trusted_path.rs](../../crates/iron-vault/src/trusted_path.rs#L25), [deployment.rs](../../crates/iron-vault/src/deployment.rs#L387), [trusted_path_report.rs](../../crates/iron-vault/src/trusted_path_report.rs#L23)
- **What happens:** The pure rules import `DeploymentProfile` and `SERVICE_ACCOUNT` from `deployment`; `deployment` has an inherent impl on `ServicePaths`, which is defined in `trusted_path_report`. The deployment model therefore lives in the consumer module, and the rules depend on the adapter that reads `/etc/passwd` and the environment.
- **Why it matters:** The purity guarantee tested by `module_performs_no_io` covers `trusted_path.rs` textually, but not its dependency direction; a future change in `deployment` can change rule behaviour, and the model's ownership is unclear.
- **Smallest fix:** Move `ServicePaths` into `deployment` (or a small `paths` module) and let `trusted_path_report` import it; replace the rules' `DeploymentProfile` input with the small values they need (binary owner rule and caution applicability), or move `ExpectedOwner`/`SERVICE_ACCOUNT` beside the profile.
- **Acceptance check:** The module dependency graph has no rule-to-adapter edge, and `serve`/`trusted_path_report` still build with the moved `ServicePaths`.

### A17-09 — Caution documentation says only the Protected profile

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [trusted_path.rs](../../crates/iron-vault/src/trusted_path.rs#L454), [trusted_path.rs](../../crates/iron-vault/src/trusted_path.rs#L643), [trusted_path/tests.rs](../../crates/iron-vault/src/trusted_path/tests.rs#L1120)
- **What happens:** `check_with_cautions` is documented as cautioning "only the protected profile's binary", but `Walk::caution` uses `profile.is_service_account_install()`, so Container cautions too; the test `container_applies_the_protected_owner_rules` asserts it.
- **Why it matters:** The doc tells a Container operator that cautions cannot occur, which is false.
- **Smallest fix:** Say "Protected and Container" (the service-account profiles) in the doc and the inline comment.
- **Acceptance check:** Doc review; the wording names both profiles.

### A17-10 — A service account mapped to uid 0 is accepted

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [deployment.rs](../../crates/iron-vault/src/deployment.rs#L342), [linux-package.md](../../design/linux-package.md#L155)
- **What happens:** `ProfileEnv::service_owner(Protected|Container)` returns `ExpectedOwner { uid }` for whatever uid `/etc/passwd` gives `iron-vault`. If that entry maps to 0, `require_service_account` sees `0 == 0` and lets the service run as root; all trusted-path leaves then expect root, and the service account boundary is gone. The `.deb` postinst refuses a pre-existing `iron-vault` account with uid 0 (system uid above 0), but a manual install or a hand-edited passwd file has no binary-side guard.
- **Why it matters:** The spec requires a dedicated service account, and the service's own docs say root would pass the path checks; accepting a root-mapped account converts a package-time check into the only defence. Root is outside the threat model, so this is a hardening gap, not a boundary bypass.
- **Smallest fix:** In `service_owner`, treat `service_account_uid == Some(0)` as `MissingServiceAccount` (or add a `ServiceAccountIsRoot` variant with a clear message), and add a test.
- **Acceptance check:** `service_owner(Protected)` with `service_account_uid: Some(0)` errors, and a protected startup as root with that mapping is refused before `serve`.

## Preservation checks

- The deployment profile is fixed at build time: `dev-mode` and `container` cannot combine (`compile_error!`), `current()` is a `const fn`, and no config, flag or environment can switch it; `version()` lists every feature and the test compares the list with `Cargo.toml`.
- `trusted_path.rs` stays pure: `module_performs_no_io` scans its source for filesystem/environment calls and imports.
- The symlink boundary stays: 40 nested links pass and 41 are refused; a symlink loop, a non-root link or a non-root parent is refused; a leaf symlink is refused for `StateFile`, `AdminCertificate`, `AdminPrivateKey`, `LogDir` and `UnlockHandoff`.
- Sticky ancestors stay refused for state, config, TLS materials and the handoff, and allowed for the binary/runtime; the `LogDir` exception still permits a root-owned group-writable `/var/log`.
- `admin_file::read` keeps `O_NOFOLLOW|O_NONBLOCK`, the exact walk-versus-open identity comparison, the 1 MiB cap and the `Zeroizing<Vec<u8>>` return; a replaced, symlinked, FIFO or oversized file is refused.
- The handoff keeps the 128-byte cap, one trailing newline, the no-bytes-in-errors rule and the `Zeroizing` buffer; the unseal-failure flag stays root-owned, regular and non-symlink.
- The bundle keeps `O_CREAT|O_EXCL` 0600, the hard-link publish, the directory fsync and the partial-file cleanup on every non-kept ending.
- The attempt limiter keeps threshold 5, 30-second base, 15-minute cap, the doubling table and the "restart clears, `lock` does not" contract; caller tokens come only from `OsRng`.
- The recovery reminder keeps the inclusive interval boundary, the 7-day spacing and the unusable-record path; library errors keep their fixed labels and never format `Display`.
- `secret_types_tests` keeps its compile-time no-`Clone`/`Copy`/`Display`/serde assertions and the marker checks for both `Debug` forms.

## Cross-references

- A16 (logging): consumes `TrustedPathRule::LogDir` and `LibraryError`; the `LogDir` doc and the `Unsupported` contract are shared.
- A10 (state, serving, listeners) and A8 (service context): consume `HardeningReport`, `PasswdSource`, `DeploymentProfile` and `AttemptLimiter`; the `memory_unprotected` and host-unlock decisions are there.
- A5 (CLI shell and service startup): orders `harden_process`, `Accounts::read`, `ProfileEnv::from_process` and `require_service_account`; the uid-0 finding is best fixed in `deployment` and observed there.
- A14 (config check): uses `admin_file::read` for a route's pinned CA.
- IT3 (lifecycle and host-unlock tests): exercises `unseal_failed_present` and the handoff outcomes end to end.
- Global documentation finding: `design/implementation-specification.md` still says Apache-2.0; not local to this unit.
