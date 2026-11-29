# A8 — Service context core

- Crate: `iron-vault`
- Review unit: `ServiceContext` state machine and two-lock discipline, unlock/lock/stop, admission pause and snapshot installation, detached config check, owner-lock file, approver presence and TPM helper/signer, unit tests
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`module reviewer`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 4/5 | The context is the application service over the pure policy, store and TPM contexts, with the state machine kept in its own module; the only aggregate-level escape is the known detached-task lifetime gap. |
| Fit for purpose | 4/5 | The §15 transitions, unlock/lock/stop, admission pause and TPM flows are implemented and well tested; blocking work on the service runtime and the known lifetime issue are the material gaps. |
| Parsimony | 4/5 | Every field has a live use and the `ApprovalReview`/`Settler`/`Presigned` split buys cancel-safety; a few production-public methods (`enter_checking`) exist only for tests. |
| DRY | 4/5 | The shared `withdraw`, storage and check helpers are genuinely shared, but the spawn-blocking-plus-Arc pattern and the PIN denial wording are repeated in several files. |
| Performance/security | 3/5 | Zeroization, redacted `Debug`, fail-closed owner-lock reads and bounded TPM frames are strong; durable approval I/O on the single-threaded runtime and the known detached lifetime escape are material hazards. |
| Documentation | 3/5 | The module docs are unusually precise about lock order and cancel safety, but two literal statements about listener provenance and pause withdrawal are wrong, and the approval design doc still describes the old TPM ordering. |
| Design intent | 4/5 | The state model, pause, owner lock and TPM statuses match the specification; the blocking runtime work weakens the pause's "503 at once" promise and the lifetime gap is a documented, accepted deviation. |

**Module overall:** 3.7/5 (mean of the seven axes).

## Assessment

Unit A8 is the service's application core: one `ServiceContext` owns the service-wide lock, the context mutex, the snapshot holder, the vault identity, the open vault, the request listener set and the TPM helper socket. Every admin command goes through it. The module documentation is unusually explicit about two-lock ordering, cancel-safe detached checks and the admission pause. The state transitions match the §15 diagram, the pause stores `checking` before the commit and keeps the old snapshot for requests already admitted, the owner-lock file is written before withdrawal, and the TPM path has the specified statuses, a fresh-nonce presence proof and zeroizing secret types. The tests are meaningful: the unit tests cover the fail-closed settle guard, the memory guard and attempt accounting, while integration tests cover lock drains, identity lifetime, listener rebuilds and aborted approvals.

The weaknesses are localized but real. Approval step 1 and steps 2 to 6 run synchronous vault opening, durable writes and fsyncs on the service's current-thread runtime, so a config approval stalls proxying and the `503`s the pause promises. The recorded detached-check lifetime issue also lets a check reinstall a snapshot and vault writer after the last context is dropped. Documentation has two literal inaccuracies around listener provenance and pause withdrawal, and the config-approval design still describes the older TPM signing order.

## Key findings

- **Medium/confirmed — A detached check or approval can install a snapshot after the context is dropped.** `Drop` only refuses the holder ([service_context.rs](../../crates/iron-vault/src/service_context.rs#L328)), but the settle task reaches `enter_ready`, which unconditionally calls `serve_writing_through` ([service_context.rs](../../crates/iron-vault/src/service_context.rs#L1080)); the approval transaction's spawned task ([approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L364)) has the same path. This is the recorded known issue ([known_issues.md](../../design/known_issues.md#L5)), still present, and it lets the vault identity and a `VaultWriter` outlive the service contrary to [secret-handling.md](../../design/secret-handling.md#L74).
- **Medium/confirmed — Approval and presence paths do blocking I/O on the single-threaded service runtime.** Production uses `Builder::new_current_thread` ([serve.rs](../../crates/iron-vault/src/serve.rs#L75)); `review_approval` opens and decrypts the vault, writes the pending config durably and builds upstream clients on that thread ([approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L157), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L163), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L208)); the transaction reserves, signs, commits and publishes synchronously ([approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L411), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L433), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L437)); `can_ask` reads a TPM key blob synchronously ([presence.rs](../../crates/iron-vault/src/service_context/presence.rs#L284)). During the pause this delays the promised `503` and blocks every request, admin command and signal.
- **Low/confirmed — The TPM helper's 30-second deadline is per socket read, not per request.** `ask` sets the socket timeouts once ([tpm_helper.rs](../../crates/iron-vault/src/service_context/tpm_helper.rs#L110)); `read_frame` then performs two `read_exact` calls ([frame.rs](../../crates/iron-vault-tpm-protocol/src/frame.rs#L18)), so a helper that sends the length prefix and then dribbles bytes never trips the timeout while the approval holds the service-wide lock, against "waits at most 30 seconds" ([tpm-approval-signer.md](../../design/tpm-approval-signer.md#L104)).
- **Low/confirmed — The module doc says every non-Ready listener set comes from the unverified `config.toml`.** In fact the provisional set is opened only by `start`, `enter_ready` is the only rebuild ([service_context.rs](../../crates/iron-vault/src/service_context.rs#L1071)), and `withdraw` does not rebuild ([service_context.rs](../../crates/iron-vault/src/service_context.rs#L631)); after the first Ready the listeners stay the last verified set through a `lock`, a failed reload or a failed approval, even when the published `config.toml` has changed, so neither that sentence nor the book's "published config" wording ([states.md](../../book/src/reference/states.md#L118)) is exact.
- **Low/confirmed — The settle doc says entering Checking withdraws the served snapshot.** `SnapshotHolder::refuse(Checking)` deliberately withdraws nothing ([serving_snapshot.rs](../../crates/iron-vault/src/serving_snapshot.rs#L483)), because requests admitted before the pause must finish on the old snapshot ([config-approval.md](../../design/config-approval.md#L473)); the context only drops its own `OpenVault` ([service_context.rs](../../crates/iron-vault/src/service_context.rs#L970)).
- **Low/confirmed — `design/config-approval.md` still says a TPM signer authorizes in step 3 and a failed PIN consumes a version.** That contradicts `tpm-approval-signer.md`'s step-2 presence proof ([tpm-approval-signer.md](../../design/tpm-approval-signer.md#L373)) and the code, which proves the PIN in `open_signer` before reserving ([approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L20), [approval.rs](../../crates/iron-vault/src/service_context/approval.rs#L274)). `cross-cutting`.

## Remediation

[Detailed remediation guide](iron-vault-08-service-context-core-remediation.md)
