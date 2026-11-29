# Cross-crate architecture and global consistency review

- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`cross-crate reviewer`)
- Scope: the six workspace crates, their shared vocabulary, cross-crate contracts and the project-level documentation, feature and release claims
- Inputs: the reviewer brief, the project overview, the module index, the six crate reports, `reviews/gpt-6/00-overview.md` and `reviews/gpt-6/project-remediation.md`, the workspace manifests, `Cargo.lock`, `README.md`, `design/implementation-specification.md`, `design/glossary.md`, `design/known_issues.md`, the relevant product-specification sections and read-only source inspection

This review does not replace the module reviews and does not re-score modules. It asks whether the six crates actually form the bounded contexts the design claims, whether shared terms and formats agree across crate boundaries, and whether the project-level claims still match the tree.

## 1. Method

- Read every crate report and the prior review rather than assuming their findings.
- Read the workspace and crate manifests; built the actual dependency graph from the manifests and `cargo tree --offline`.
- Searched for cross-context imports, I/O in the pure crates, `tss-esapi` users, duplicate encoders, validators, error mappings and secret-type guards.
- Re-checked each prior global finding against the baseline, not against the prior review's conclusion.
- No build, test, source, test, design or Kanban write was performed. Only `cargo tree --offline`, `rg` and file reads were used.

## 2. Dependency graph and boundary verification

### 2.1 Actual graph

| Crate | Workspace dependencies | Boundary verdict |
|---|---|---|
| `iron-vault-policy` | none ([Cargo.toml](../../crates/iron-vault-policy/Cargo.toml#L12-L22)) | Pure. No filesystem, network, process, clock or TPM dependency. `std::net::SocketAddr` and `std::time::Instant` are value types passed in, not I/O. The CI guard checks the normal dependency closure ([check-policy-deps.py](../../scripts/check-policy-deps.py#L1-L95)). |
| `iron-vault-kinds` | `iron-vault-policy` only ([Cargo.toml](../../crates/iron-vault-kinds/Cargo.toml#L12-L21)) | Credential transformation. No filesystem, socket or storage import; the one OS interaction is `RecordId::new_random` through `uuid`, noted in the K1 report. |
| `iron-vault-store` | `iron-vault-kinds`, `iron-vault-policy`, `iron-vault-tpm-protocol` ([Cargo.toml](../../crates/iron-vault-store/Cargo.toml#L10-L26)) | Owns durable encrypted state, the vault, approvals, recipients and migration. It does not depend on `iron-vault`, does not link `tss-esapi`, and keeps record, manifest and approval encoders private. |
| `iron-vault-tpm-protocol` | none ([Cargo.toml](../../crates/iron-vault-tpm-protocol/Cargo.toml#L9-L13)) | Shared kernel: framing, `IVTQ`/`IVTR`, `IVTK`, TPM PIN and authorization value. No TPM, store or socket dependency. |
| `iron-vault-tpm-signer` | `iron-vault-tpm-protocol` only ([Cargo.toml](../../crates/iron-vault-tpm-signer/Cargo.toml#L24-L33)) | The only crate naming `tss-esapi`, and it is optional behind `tpm` ([Cargo.toml](../../crates/iron-vault-tpm-signer/Cargo.toml#L19-L22)). The binary is feature-gated. |
| `iron-vault` | policy, kinds, store, TPM protocol ([Cargo.toml](../../crates/iron-vault/Cargo.toml#L38-L45)) | Service binary and adapter context. It consumes the other contexts' public values and never links `tss-esapi`. |

The graph is acyclic and matches the overview: policy is foundational; kinds depends on policy; store depends on policy, kinds and the TPM protocol; the binary depends on all four; the signer depends only on the protocol. `cargo tree -p iron-vault --offline --depth 1` confirms the four workspace dependencies and no TPM library; `cargo tree -p iron-vault-tpm-signer --features tpm -i tss-esapi --offline` shows only the signer. In crate sources and crate manifests, `rg 'tss_esapi|tss-esapi'` finds the signer's manifest and `helper/tpm.rs` only; the workspace manifest holds the shared version.

### 2.2 Boundary findings

- **Policy is genuinely pure.** The crate has no I/O-capable dependency, and source inspection finds only `std::net` address types and `std::time` for rate arithmetic. The CI guard denies the runtime/socket closure, not just direct dependencies. Positive result; preserve it.
- **Kinds is pure apart from ID generation.** No storage or wire I/O. `RecordId::new_random` ([record_id.rs](../../crates/iron-vault-kinds/src/record_id.rs#L45)) is the documented exception and is a K1 finding, not a context leak.
- **Store owns durable state and does not leak it.** The storage model modules are private ([lib.rs](../../crates/iron-vault-store/src/lib.rs#L26-L70)); callers use `Vault`, `CredentialRecord`, `StateFileName`, `ConfigFileName`, approval types and migration types. `rg 'age::' crates/iron-vault/src` finds no sealing/opening in the binary, so the binary is not re-implementing store record encoding.
- **The service does not link the TPM library.** The protocol crate is pure and the signer is a separate feature-gated binary. The package script also checks the installed service binary with `ldd` ([build-deb.sh](../../scripts/build-deb.sh#L100-L104)).
- **Store's only cross-context weakness is a convention, not a model leak.** `AdmissionPaused` is an empty public trait ([transaction.rs](../../crates/iron-vault-store/src/approval/transaction.rs#L52-L59)) and `commit` takes it by reference but does not use it ([transaction.rs](../../crates/iron-vault-store/src/approval/transaction.rs#L318-L322)). The production implementation is the service's `AdmissionPause` ([serving_snapshot.rs](../../crates/iron-vault/src/serving_snapshot.rs#L551-L553)), but the store cannot enforce the binary-owned pause. See P-14.
- **The TPM protocol is not the complete shared language.** It owns framing, the key blob and the PIN, but the three signable message formats are defined in the store and re-listed in the signer. See P-11.

### 2.3 Shared validation and encoding

The review looked specifically for duplicated validation, encoding or error mapping across crates. The positive results are worth preserving:

- `CredentialMaterial::validate` is owned by kinds and called by the store on read and write ([material.rs](../../crates/iron-vault-kinds/src/material.rs#L50-L58), [record.rs](../../crates/iron-vault-store/src/record.rs#L53)); the store does not re-implement kind rules.
- Config parsing, cross-section validation and activation are one policy path used by the online check, approval and offline `config check` ([config_check.rs](../../crates/iron-vault/src/config_check.rs#L462-L476)).
- `MAX_CONFIG_LEN` is owned by store and re-exported by the admin protocol rather than copied ([protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L76)); `MAX_TPM_KEY_BLOB_LEN`, `PUBLIC_KEY_LEN` and `SIGNATURE_LEN` are owned by the protocol crate and reused by store and service.
- Store error kinds are centralised in `ErrorKindLabel`; the binary's `LibraryError` delegates to it rather than inventing a second taxonomy ([library_error.rs](../../crates/iron-vault/src/library_error.rs#L13-L46)).
- The record writer/reader pair is the notable exception: validation and writing are not tied to the reader's size bound. See P-06.

## 3. Shared vocabulary and context map

The glossary's six-crate table ([glossary.md](../../design/glossary.md#L15-L22)) agrees with the actual manifests and with `design/tpm-approval-signer.md` ([tpm-approval-signer.md](../../design/tpm-approval-signer.md#L75-L79)). The context map is otherwise consistent: policy owns decisions, kinds owns credential transformation, store owns durable encrypted state, the binary owns adapters and orchestration, the protocol is the shared kernel, and the signer owns the TPM process.

Contradictions and gaps found:

1. **`Validated config` overstates what validation proves.** The glossary says its listeners "cannot conflict" ([glossary.md](../../design/glossary.md#L337)), but no cross-section check compares listener endpoints ([validated.rs](../../crates/iron-vault-policy/src/validated.rs#L186-L195), [validated.rs](../../crates/iron-vault-policy/src/validated.rs#L249)). The runtime then binds both; the second Unix bind unlinks the first listener's live socket ([socket_file.rs](../../crates/iron-vault/src/socket_file.rs#L200-L214)). See P-08.
2. **`Listener provenance` overstates the provisional set.** The glossary says a non-Ready listener set comes from the unverified `config.toml` ([glossary.md](../../design/glossary.md#L145-L150)); after Ready-to-Locked or a failed reload, `withdraw` does not rebuild the listeners, so the verified set remains open. This is A10-03, and the glossary/book should follow the code or the code should follow the design.
3. **The implementation specification's crate table is incomplete and misdescribes kinds.** It lists four crates ([implementation-specification.md](../../design/implementation-specification.md#L7-L12)) while the workspace and glossary have six; it also gives `iron-vault-kinds` "constrained token-endpoint adapters", although kinds performs no I/O and the binary owns transport. See P-03.
4. **Two glossary rows have an empty Rust type column.** `Export passphrase` names `ExportPassphrase` in its definition but leaves the type cell empty ([glossary.md](../../design/glossary.md#L114)); `TPM approval key` leaves its type cell empty ([glossary.md](../../design/glossary.md#L310)). The TPM row for `TPM approval PIN` does name `TpmApprovalPin`/`TpmAuthValue` ([glossary.md](../../design/glossary.md#L311)).
5. **The glossary has no umbrella entry for `Configuration` or `Credential`.** It has `Parsed config`, `Validated config` and `Active policy`, and defines `Credential` only in the context notes at the end ([glossary.md](../../design/glossary.md#L354-L360)). This is a vocabulary gap, not a code defect; see P-15.

## 4. Prior global findings: status at this baseline

| Prior finding | Status | Evidence at baseline |
|---|---|---|
| Apache-2.0 vs MPL-2.0 in `design/implementation-specification.md` | **Open** | Workspace and package say MPL-2.0 ([Cargo.toml](../../Cargo.toml#L10)); the changelog records the move from Apache ([CHANGELOG.md](../../CHANGELOG.md#L163)); the implementation spec still says Apache-2.0 in Q-7 and §4 ([implementation-specification.md](../../design/implementation-specification.md#L63), [implementation-specification.md](../../design/implementation-specification.md#L93)). P-01. |
| README TPM release-status wording vs dated design evidence | **Open, and broader** | README says TPM unlock and the TPM approval signer have had no real-machine check ([README.md](../../README.md#L65-L69), [README.md](../../README.md#L76-L80)); the book repeats it ([tpm-unlock.md](../../book/src/cookbook/tpm-unlock.md#L10), [tpm-approval.md](../../book/src/cookbook/tpm-approval.md#L4)). The TPM unlock gate is met on 2026-11-27 ([tpm-unlock.md](../../design/tpm-unlock.md#L660-L664)); the signer's release check completed on 2026-11-26 ([tpm-approval-signer.md](../../design/tpm-approval-signer.md#L588-L595)). P-02. |
| Implementation-spec crate table lists four crates while the workspace has six | **Open** | Four rows ([implementation-specification.md](../../design/implementation-specification.md#L7-L12)); six in the glossary ([glossary.md](../../design/glossary.md#L15-L22)); TPM manifests and design exist ([tpm-approval-signer.md](../../design/tpm-approval-signer.md#L621-L622)). P-03. |
| Duplicate `rand`/`rand_core`/`getrandom` generations | **Open; forcing dependencies identified; no weak random source demonstrated** | Two of each remain ([Cargo.lock](../../Cargo.lock#L940-L960), [Cargo.lock](../../Cargo.lock#L2062-L2106)). `rand 0.8.8` is forced by `age`/`age-core`; `rand 0.10.3` only by dev-dependency `proptest`; `rand_core 0.6.4` is the direct workspace version and the RustCrypto/age version; `rand_core 0.10.1` comes through proptest's `chacha20`; `getrandom 0.2.17` is used by `rand_core 0.6.4` and `ring`; `getrandom 0.4.3` by the store, `uuid`, `tss-esapi` (with `tpm`) and proptest's rand. The production split is explained; `rand`/`rand_core` 0.10 are test-only. `base64` is also duplicated (0.22.1 via age/age-core/reqwest; 0.23.1 via hyper-util/pem/kinds/policy), but it is not a randomness source. P-04. |
| `design/known_issues.md` detached config-check lifetime | **Open** | The issue is still recorded ([known_issues.md](../../design/known_issues.md#L5-L18)); `Drop` only refuses the holder ([service_context.rs](../../crates/iron-vault/src/service_context.rs#L325-L331)); `enter_ready` still unconditionally calls `serve_writing_through` ([service_context.rs](../../crates/iron-vault/src/service_context.rs#L1079-L1081)); the approval task still spawns ([approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L364-L368)). P-07. |
| Prior P-05 release-evidence gaps | **Open** | The acceptance index still marks real-provider and install runs as gaps ([v0-acceptance.md](../../design/v0-acceptance.md#L41), [v0-acceptance.md](../../design/v0-acceptance.md#L80), [v0-acceptance.md](../../design/v0-acceptance.md#L264), [v0-acceptance.md](../../design/v0-acceptance.md#L274), [v0-acceptance.md](../../design/v0-acceptance.md#L289)). P-05. |

No prior global finding is fixed. The README finding is superseded in scope by the book pages that repeat the same stale claim.

## 5. Cross-crate findings

Each finding is recorded once here with cross-crate evidence. Module-local details, including exact local fixes, remain in the module guides.

### P-01 — The implementation specification still mandates Apache-2.0

- **Severity:** medium; **confidence:** confirmed; **axis:** Documentation / design intent.
- Evidence: [Cargo.toml](../../Cargo.toml#L10), [CHANGELOG.md](../../CHANGELOG.md#L163), [implementation-specification.md](../../design/implementation-specification.md#L63), [implementation-specification.md](../../design/implementation-specification.md#L93), [LICENSE](../../LICENSE#L1).
- Consequence: an implementer following the design receives a licence instruction that conflicts with the workspace, package metadata, source headers and root licence. This is a governance/documentation conflict, not a legal opinion.
- Smallest fix: update Q-7 and §4 to MPL-2.0, or stop and resolve the owner's intent before changing anything; do not mechanically relicense files. Search maintained release/package documentation for the same claim.
- Acceptance: no maintained design/README/book/package statement says Apache-2.0; `Cargo.toml`, `LICENSE`, package metadata and SPDX headers agree.

### P-02 — README and book TPM release-status claims contradict dated design evidence

- **Severity:** low; **confidence:** confirmed; **axis:** Documentation.
- Evidence: [README.md](../../README.md#L65-L69), [README.md](../../README.md#L76-L80), [tpm-unlock.md](../../book/src/cookbook/tpm-unlock.md#L10), [tpm-approval.md](../../book/src/cookbook/tpm-approval.md#L4), [tpm-unlock.md](../../design/tpm-unlock.md#L660-L664), [tpm-approval-signer.md](../../design/tpm-approval-signer.md#L588-L595).
- Consequence: a reader is told no real-machine check exists for two components whose design gates record hardware and emulator runs. The book and the design cannot both be current; a reader cannot tell which qualifications still apply.
- Smallest fix: update the README and both recipes to state the dated gate results, supported OS, emulated versus firmware TPM, skipped items and the remaining package/Compose/provider gates; link the evidence records. Keep the whole-package release-check caveat.
- Acceptance: README and both TPM recipes state the same current scope and link the same evidence; no stale "no release check" sentence remains for those TPM components.

### P-03 — The implementation-spec architecture table is incomplete and misdescribes kinds

- **Severity:** low; **confidence:** confirmed; **axis:** Documentation / DDD.
- Evidence: [implementation-specification.md](../../design/implementation-specification.md#L7-L12), [glossary.md](../../design/glossary.md#L15-L22), [iron-vault-tpm-protocol/Cargo.toml](../../crates/iron-vault-tpm-protocol/Cargo.toml#L9-L13), [iron-vault-tpm-signer/Cargo.toml](../../crates/iron-vault-tpm-signer/Cargo.toml#L19-L33), [tpm-approval-signer.md](../../design/tpm-approval-signer.md#L621-L622).
- Consequence: the architecture inventory omits the shared protocol crate and the process-isolated signer, and attributes token-endpoint adapters to a pure crate. A reader cannot derive the process boundary or the "only the signer links tss-esapi" rule from the implementation specification.
- Smallest fix: add the two TPM crates, describe the protocol as a shared kernel and the signer as the only `tss-esapi` user, and correct the kinds row to credential transformation and OAuth wire formats with no I/O.
- Acceptance: the table matches `crates/*/Cargo.toml`, the glossary's six rows and the dependency graph; no crate is described as doing I/O in a pure context.

### P-04 — Duplicate random-source, and an additional base64, generation remain

- **Severity:** low; **confidence:** confirmed; **axis:** Parsimony / supply chain.
- Evidence: [Cargo.lock](../../Cargo.lock#L940-L960), [Cargo.lock](../../Cargo.lock#L2062-L2106), [Cargo.lock](../../Cargo.lock#L200-L209); `cargo tree -d --offline`; workspace comments at [Cargo.toml](../../Cargo.toml#L42-L55), [Cargo.toml](../../Cargo.toml#L77-L79), [Cargo.toml](../../Cargo.toml#L124-L127).
- Forcing dependencies: `rand 0.8.8` ← `age 0.12.1`/`age-core 0.12.0`; `rand 0.10.3` ← dev-only `proptest 1.12.0`; `rand_core 0.6.4` ← direct workspace, `crypto-bigint`/`elliptic-curve` and `p256`/age; `rand_core 0.10.1` ← `chacha20`/`proptest` (dev only); `getrandom 0.2.17` ← `rand_core 0.6.4` and `ring 0.17.14`; `getrandom 0.4.3` ← store, `uuid 1.29.0`, `tss-esapi 7.7.0` (with `tpm`) and proptest's rand. `base64` 0.22.1 ← age/age-core/reqwest; 0.23.1 ← hyper-util/pem/kinds/policy.
- Consequence: two copies of each random-source crate and two base64 copies increase audit and upgrade work. The production random sources are not demonstrated weak; the 0.10 generation is test-only today. The real risk is a future production dependency pulling a third generation.
- Smallest fix: record the forcing dependency in each upgrade ticket or a manifest comment; before adding or bumping, run `cargo tree -d`; do not force incompatible crypto traits together or downgrade `base64` across incompatible APIs. Add one version only when an upstream permits it.
- Acceptance: `cargo tree -d --offline` shows no third `rand`/`rand_core`/`getrandom` generation and any remaining duplicate names its forcing dependency; no production crate depends on the proptest-only generation.

### P-05 — Release-evidence gaps are still open and are not code defects

- **Severity:** low; **confidence:** confirmed; **axis:** Fit for purpose / release evidence.
- Evidence: [v0-acceptance.md](../../design/v0-acceptance.md#L41), [v0-acceptance.md](../../design/v0-acceptance.md#L80), [v0-acceptance.md](../../design/v0-acceptance.md#L264), [v0-acceptance.md](../../design/v0-acceptance.md#L274), [v0-acceptance.md](../../design/v0-acceptance.md#L289).
- Consequence: real-provider, install-check and real-API streaming gates remain unproven; unit tests must not be read as satisfying them.
- Smallest fix: execute the owner-controlled checks with disposable credentials and the intended protected deployment, record revision, platform, cases, failures and skips in evidence documents, then update the indexes only for what was demonstrated.
- Acceptance: each executed check has an evidence record and the indexes no longer call it a gap; anything not executed remains a gap, not a claim.

### P-06 — A static or Basic secret can create a record the next open declares unreadable

- **Severity:** high; **confidence:** confirmed; **axis:** Fit for purpose / security of durable data.
- Evidence: [material.rs](../../crates/iron-vault-kinds/src/material.rs#L50-L58), [basic_kind.rs](../../crates/iron-vault-kinds/src/basic_kind.rs#L78-L88), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L83-L84), [write.rs](../../crates/iron-vault-store/src/vault/write.rs#L456-L460), [load.rs](../../crates/iron-vault-store/src/vault/load.rs#L18-L26), [load.rs](../../crates/iron-vault-store/src/vault/load.rs#L101-L105), [store_fs.rs](../../crates/iron-vault-store/src/store_fs.rs#L124-L130).
- Consequence: `CredentialMaterial::validate` and `basic_kind::validate` enforce only non-empty/content rules; an owner-input frame may carry up to 64 KiB. The writer seals and durably writes the record without comparing its encoded or sealed length with `MAX_RECORD_FILE_LEN`. The next open's bounded read refuses the file as damaged/unreadable. That credential's material is lost from the service view and every route using it becomes unavailable; recovery requires the owner to replace or reset.
- Smallest fix: enforce `MAX_RECORD_FILE_LEN` in `seal_record`/the record write path before the durable replace, returning a typed too-large error; alternatively add a documented static/Basic field bound in kinds. The writer check is preferred because it protects every caller and future kind.
- Acceptance: an add/replace with a near-64 KiB static key or Basic pair fails with a typed, secret-free error and leaves the vault unchanged; a write at the limit is healthy on reopen; a write one byte over is refused before the durable replace.

### P-07 — A detached config check or approval can reinstall a vault writer after the last context is dropped

- **Severity:** medium; **confidence:** confirmed; **axis:** DDD / lifecycle security.
- Evidence: [known_issues.md](../../design/known_issues.md#L5-L18), [service_context.rs](../../crates/iron-vault/src/service_context.rs#L325-L331), [service_context.rs](../../crates/iron-vault/src/service_context.rs#L1079-L1081), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L364-L368).
- Consequence: the detached settle task owns its own `Arc`s and can reach `enter_ready` after the last `ServiceContext` has dropped. `serve_writing_through` installs a new `VaultWriter` and the vault identity it holds, so the identity outlives the service, contrary to the secret-handling rule. The production window is narrow because dropping the last context normally means process exit, but a future embedding or test can hit it.
- Smallest fix: make `enter_ready` install a snapshot/writer only while a liveness guard proves the context is still owned; otherwise settle the state without publishing. Alternatively make the holder reject a write after `Drop`'s refusal. Keep the "check always settles" property for a live context.
- Acceptance: drop the last context while a check is in flight; the check completes without a writer or identity in the holder, no `Checking` state is stranded for a live context, and existing lock-drain tests still pass.

### P-08 — Duplicate listener endpoints pass validation and shadow one another at runtime

- **Severity:** medium; **confidence:** confirmed; **axis:** DDD / design intent.
- Evidence: [validated.rs](../../crates/iron-vault-policy/src/validated.rs#L186-L195), [listener.rs](../../crates/iron-vault-policy/src/listener.rs#L45-L62), [socket_file.rs](../../crates/iron-vault/src/socket_file.rs#L200-L214), [request_listeners.rs](../../crates/iron-vault/src/request_listeners.rs#L222-L237), [glossary.md](../../design/glossary.md#L337).
- Consequence: two listeners with the same Unix path are both accepted and opened; the second bind's `remove_stale` unlinks the first listener's live socket, so callers reach whichever policy was opened last while the first listener is unreachable and no activation error names the conflict. Two listeners with the same TCP address fail the second bind and are left out and reported as a listener failure. The glossary promises listeners cannot conflict.
- Smallest fix: add one validation check over the listener map's endpoints and refuse duplicates with a named error. Do not encode precedence by map order. The runtime half in A10/P1 remains the local guide.
- Acceptance: `config check` and approval reject two listeners with the same Unix path or TCP address, naming both; a runtime test shows no live socket is unlinked; unique listener configs behave as before.

### P-09 — Rate-limit buckets start at the config-check instant, not when Ready begins

- **Severity:** medium; **confidence:** confirmed; **axis:** Fit for purpose / design intent.
- Evidence: [rate_limiter.rs](../../crates/iron-vault-policy/src/rate_limiter.rs#L102-L108), [config_check.rs](../../crates/iron-vault/src/config_check.rs#L448-L455), [service_context.rs](../../crates/iron-vault/src/service_context.rs#L1045-L1081), [configuration.md](../../book/src/reference/configuration.md#L518-L522).
- Consequence: `RateLimiter::new` records `Instant::now()` while the check is still building clients and the snapshot; listener rebuild and publish happen later in `enter_ready`. The bucket therefore refills during the interval before Ready, contrary to the documented "starts empty each time the service becomes Ready". A slow check or listener rebuild grants early requests tokens they should not have; the burst is still bounded, so this is not an authorization bypass.
- Smallest fix: construct or rebase the limiter at the Ready transition (`enter_ready`), or pass the Ready instant into the snapshot's limiter. Keep the policy API pure by letting the binary supply the instant.
- Acceptance: with an artificially delayed check/listener rebuild, the first request immediately after Ready sees an empty bucket and the documented retry; a test inspects `level_at(ready_instant)` as zero.

### P-10 — The TPM test harness can issue destructive `tpm2-*` commands against a real TPM

- **Severity:** medium; **confidence:** confirmed; **axis:** Performance/security (test safety).
- Evidence: [swtpm.rs](../../crates/iron-vault-tpm-signer/tests/swtpm.rs#L47-L75), [tpm_approver_linux.rs](../../crates/iron-vault/tests/tpm_approver_linux.rs#L56-L58), [tpm_approver_linux.rs](../../crates/iron-vault/tests/tpm_approver_linux.rs#L644-L650), [approver_add_tpm.rs](../../crates/iron-vault/tests/signers/approver_add_tpm.rs#L383-L388), [tpm-signer-check.sh](../../scripts/release/tpm-signer-check.sh#L546-L550).
- Consequence: both test suites trust `IRON_VAULT_SWTPM` and call `set_da`/`tpm2_dictionarylockout`, `tpm2_clear` and `tpm2_changeauth` without verifying the target is an emulator. The release script has exactly the IBM-manufacturer guard the harnesses lack. A mis-set variable or copied command can clear or change a real TPM's authorization/lockout state.
- Smallest fix: one shared guard that reads `TPM2_PT_MANUFACTURER` and refuses any non-emulator TCTI before the first destructive command, used by both crates' harnesses and aligned with the release script. Keep the ignored tests; do not rely on the doc warning.
- Acceptance: a harness invoked with a non-emulator TCTI exits before any `tpm2_dictionarylockout`, `tpm2_clear` or `tpm2_changeauth`; the swtpm CI job still runs the same tests.

### P-11 — The signable-message table is duplicated outside the shared TPM protocol crate

- **Severity:** low; **confidence:** confirmed; **axis:** DRY / signing-boundary design.
- Evidence: [encoding.rs](../../crates/iron-vault-store/src/approval/encoding.rs#L20-L27), [proof_payload.rs](../../crates/iron-vault-store/src/approval/proof_payload.rs#L24-L31), [message.rs](../../crates/iron-vault-tpm-signer/src/message.rs#L8-L21), [lib.rs](../../crates/iron-vault-tpm-protocol/src/lib.rs#L32-L43), [tpm-approval-signer.md](../../design/tpm-approval-signer.md#L197-L199).
- Consequence: the store's encoders and the signer's `SIGNABLE` table are independent copies of the three `(magic, version, length)` rules. Drift is fail-closed if the signer is narrower, but a widened entry enlarges the TPM signing oracle the design deliberately limits. The protocol crate is the only crate both binaries can share because the signer must not depend on the store.
- Smallest fix: move the three triples, or a `MessageKind` classifier, into `iron-vault-tpm-protocol`; have the store build payloads from the constants and the signer classify with the shared table. Keep the exact-length and exact-version checks.
- Acceptance: a grep for `b"IVAP"`, `b"IVPP"` and `b"IVMA"` finds them only in the protocol crate (plus tests/design examples); the signer's wrong-magic/version/length tests still pass.

### P-12 — The secret-handling inventory and its compile-time guard are incomplete across crates

- **Severity:** low; **confidence:** confirmed; **axis:** Security hygiene / documentation.
- Evidence: [secret-handling.md](../../design/secret-handling.md#L12-L19); [pin.rs](../../crates/iron-vault-tpm-protocol/src/pin.rs#L100-L101); [export_identity.rs](../../crates/iron-vault-store/src/export_identity.rs#L40-L40); [import.rs](../../crates/iron-vault-store/src/import.rs#L45-L55); [import_check.rs](../../crates/iron-vault-store/src/import_check.rs#L123-L128), [import_check.rs](../../crates/iron-vault-store/src/import_check.rs#L231-L236); [secret_types_tests.rs](../../crates/iron-vault-store/src/secret_types_tests.rs#L20-L36); [init/tests.rs](../../crates/iron-vault-store/src/init/tests.rs#L289-L313); [lib.rs](../../crates/iron-vault-tpm-protocol/src/lib.rs#L23-L30); [lib.rs](../../crates/iron-vault-tpm-signer/src/lib.rs#L9-L11).
- Consequence: the design says every secret-bearing type is listed and has no `Clone`, and that each crate's `secret_types_tests` enforces it. `TpmApprovalPin` and `TpmAuthValue` are absent from the inventory; `TpmAuthValue` derives `Clone`; `ExportPassphrase`, `ImportKeys`, `OpenedBundle` and `VerifiedBundle` are missing from the inventory, and only `ExportPassphrase` has a compile-time assertion. Neither TPM crate has a `secret_types_tests` module. No live disclosure was found, but a future `Debug`/`Clone` regression in these types would not fail a guard.
- Smallest fix: add the missing rows; add `secret_types_tests` to both TPM crates; remove `TpmAuthValue`'s `Clone` or document a reviewed exception with an assertion; include the vault identity in the init leak scan.
- Acceptance: every secret-bearing type in the workspace has an inventory row and a trait/Debug assertion; `TpmAuthValue` is non-`Clone` or the exception is documented; a grep for the types finds the inventory.

### P-13 — The OAuth text-field rule is duplicated in the admin list decoder

- **Severity:** low; **confidence:** confirmed; **axis:** DRY.
- Evidence: [oauth_field.rs](../../crates/iron-vault-kinds/src/oauth_field.rs#L87-L108), [oauth.rs](../../crates/iron-vault/src/admin/protocol/list/oauth.rs#L84-L92).
- Consequence: `oauth_field::check` is `pub(crate)`, so `take_text` reimplements the same non-empty, `MAX_TEXT_LEN` and control-character rule. Only the constant is shared. A tightening in one place and not the other becomes a frame rejection or a `status`/`list` divergence.
- Smallest fix: expose the rule from kinds (for example `OAuthField::check_text`) and use it in the admin decoder; keep the constant shared.
- Acceptance: one implementation of the text-field rule; boundary tests at exactly `MAX_TEXT_LEN` and with a control character pass through both the kinds constructor and the admin decoder.

### P-14 — `AdmissionPaused` is a marker the store cannot enforce

- **Severity:** low; **confidence:** confirmed; **axis:** DDD / boundary enforcement.
- Evidence: [transaction.rs](../../crates/iron-vault-store/src/approval/transaction.rs#L52-L59), [transaction.rs](../../crates/iron-vault-store/src/approval/transaction.rs#L318-L322), [serving_snapshot.rs](../../crates/iron-vault/src/serving_snapshot.rs#L551-L553).
- Consequence: any type can implement the empty public trait, and `commit` never reads it. The production path pauses correctly, but the store's "a commit cannot run unless admission is paused" is a convention rather than a type guarantee, and a future caller can bypass it without a compile error.
- Smallest fix: make the proof unforgeable across the crate boundary (for example, a store-owned `commit` callback that runs only after the caller pauses, or a sealed proof minted through a store API the binary implements); at minimum rename it to a proof type, document the sole production implementation and add a test that a dummy implementation cannot commit.
- Acceptance: a caller cannot call the production commit path without holding the real pause guard; the one production implementation remains, and the existing pause-before-commit test still passes.

### P-15 — Glossary rows and terms lag the public vocabulary

- **Severity:** low; **confidence:** confirmed; **axis:** Documentation / ubiquitous language.
- Evidence: [glossary.md](../../design/glossary.md#L15-L22), [glossary.md](../../design/glossary.md#L114), [glossary.md](../../design/glossary.md#L145-L150), [glossary.md](../../design/glossary.md#L310), [glossary.md](../../design/glossary.md#L337), [glossary.md](../../design/glossary.md#L354-L360), [implementation-specification.md](../../design/implementation-specification.md#L7-L12).
- Consequence: the glossary is the project's ubiquitous language, but it has no `Configuration` or `Credential` entry, leaves two Rust type cells empty, and carries two claims the code contradicts (`Validated config` listener uniqueness and `Listener provenance` after Ready). Readers cannot treat it as the single vocabulary.
- Smallest fix: fill the type cells; add or explicitly alias the umbrella terms; correct `Validated config` after P-08 and `Listener provenance` after A10-03; keep the six-crate table as the context map and make the implementation spec point to it.
- Acceptance: every table row has a definition, context and type or an explicit non-Rust marker; the listener claims match the code; the six-crate context map is consistent with the manifests and implementation spec.

### P-16 — The config-digest text format is implemented twice

- **Severity:** low; **confidence:** confirmed; **axis:** DRY.
- Evidence: [approval.rs](../../crates/iron-vault-store/src/approval.rs#L145-L151), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L836-L840), [client.rs](../../crates/iron-vault/src/cli/client.rs#L506).
- Consequence: the store's `ConfigDigest::Display` and the admin protocol's `digest_text` both encode `blake2b:` plus 64 lowercase hex digits; the admin result carries raw `[u8; 32]`, so the CLI cannot use the store's type. A change in one formatting site can make the CLI and logs disagree.
- Smallest fix: expose a public `ConfigDigest::from_bytes` (or a store formatting helper) and have the admin result/CLI use the store's `Display`; alternatively make `digest_text` delegate to a shared function.
- Acceptance: one implementation of the `blake2b:` format; a test compares the admin/CLI output with `ConfigDigest::of(bytes).to_string()`.

### P-17 — A provider error body with a wrongly typed sibling is classified `Malformed`

- **Severity:** low; **confidence:** confirmed; **axis:** Fit for purpose / cross-crate behaviour.
- Evidence: [oauth_token_response.rs](../../crates/iron-vault-kinds/src/oauth_token_response.rs#L98-L110), [refresh.rs](../../crates/iron-vault/src/token_slots/refresh.rs#L104-L110).
- Consequence: `TokenResponse::parse` type-checks the whole body into `RawTokenResponse` before it reads `error`, so `{"error":"invalid_grant","access_token":5}` is `Malformed`, not `Refused(InvalidGrant)`. `RefreshFailure::of_response` maps it to `Unparseable`; for a `rotation = "never"` token slot, a refused refresh token is retried instead of reaching needs-login. The behaviour spans kinds and the token-slot consumer.
- Smallest fix: inspect the top-level `error` before typed fields (for example, deserialize to a small enum/value first, then parse the success shape), preserving "any error field wins".
- Acceptance: an error body with a wrongly typed sibling returns `Refused(InvalidGrant)`; the refresh path reaches needs-login for `rotation = "never"`; a server-error status still maps as before.

## 6. Ranked top-10 cross-crate findings

| Rank | ID | Severity | Finding |
|---:|---|---|---|
| 1 | P-06 | High | A static/Basic secret can create a record larger than the reader's 64 KiB bound, so the next open loses it as damaged. |
| 2 | P-07 | Medium | A detached check or approval can reinstall a vault writer and identity after the last context is dropped. |
| 3 | P-08 | Medium | Duplicate listener endpoints pass policy validation; the second Unix bind unlinks the first live socket. |
| 4 | P-09 | Medium | Rate-limit buckets start at the config-check instant, not when Ready begins, contradicting the documented guarantee. |
| 5 | P-10 | Medium | The TPM test harnesses can run destructive `tpm2-*` commands against a real TPM before checking it is an emulator. |
| 6 | P-01 | Medium | The implementation specification still mandates Apache-2.0 while the workspace is MPL-2.0. |
| 7 | P-11 | Low | The three signable message formats are duplicated outside the shared TPM protocol crate, leaving the signing oracle table to drift. |
| 8 | P-12 | Low | The secret-type inventory and compile-time assertions omit the TPM and migration secret types, and `TpmAuthValue` is `Clone`. |
| 9 | P-02 | Low | README and book TPM release-status claims contradict the dated design evidence. |
| 10 | P-03 | Low | The implementation-spec crate table lists four crates and misdescribes kinds; the workspace has six. |

Below the top ten but still open: P-04 duplicate dependency generations, P-05 release-evidence gaps, P-13 OAuth text-rule duplication, P-14 admission-pause marker, P-15 glossary completeness, P-16 digest formatting, P-17 provider-error classification.

## 7. Preservation checks

These cross-crate properties must not regress while any finding above is fixed:

- The dependency graph stays acyclic: policy ← kinds ← store ← `iron-vault`; protocol ← store and signer; `iron-vault` never depended on by another crate.
- Policy stays pure; the CI dependency guard stays in `ci.yml`. Kinds gains no filesystem or network dependency.
- Only `iron-vault-tpm-signer` names `tss-esapi`, behind its `tpm` feature; `/usr/bin/iron-vault` never links `libtss2`.
- Store keeps record, manifest, approval and recipient encodings private; the binary keeps using `Vault`, `CredentialRecord`, `StateFileName`, `ConfigFileName` and the approval types rather than re-encoding files.
- One outbound-client constructor, no ambient proxy, no redirects with credentials, and the final check immediately before transport remain as reviewed in A13.
- The approval transaction's durable order and the one-load admission model remain: pause before commit, commit before publish, requests admitted before the pause finish on their snapshot.
- Secret-bearing types keep redacted `Debug`, zeroization and no `Clone`/`Display`/serde except a documented, asserted exception.
- The admin protocol stays canonical, peer-checked before the first byte, with a `0600` socket.
- The policy/kinds/store test oracles (known-answer vectors, property tests, fault and power-cut suites) stay; cross-crate fixes must add tests at the seam they change.

## 8. Limits

This review verified manifests and source statically. It did not run the test suites, the release scripts, a TPM or a provider. The absence of a finding is not a security certification; module reports own the detailed local evidence and remediation.
