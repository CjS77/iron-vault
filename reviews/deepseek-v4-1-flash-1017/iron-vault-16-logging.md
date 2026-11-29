# A16 — Logging

- Crate: `iron-vault`
- Review unit: `crates/iron-vault/src/logging.rs` and `crates/iron-vault/src/logging/**`
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (opencode)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 4/5 | The module is a clean adapter around `tracing`, but `LogDestination` is a public `PathBuf` holder whose trust and reserved-directory invariants are enforced by its callers rather than by construction, and the audit/logging modules depend on each other for the schema constant and the destination value. |
| Fit for purpose | 4/5 | JSON Lines encoding, dependency caps, journal refusal, rotation, permissions, torn-record repair, switching and the failure latch all work and are extensively tested; record atomicity rests on an unstated `tracing-subscriber` buffering guarantee that no test pins. |
| Parsimony | 5/5 | The smallest design that meets the need: one formatter, one switch, two writers, one latch, and no speculative abstraction or configuration knob. |
| DRY | 4/5 | Envelope keys are duplicated between `RecordFormat` and `audit::CONSTANT_FIELDS`, and the test scratch-directory helpers are copied across module tests; otherwise formatting, policy and error mapping are single-sourced. |
| Performance/security | 4/5 | The trusted-path descriptor pattern, per-open file verification, inode-based rotation, caps and fail-closed latch are strong; the approved log-directory path is logged without the non-ASCII escaping used for configured names, and record atomicity depends on a dependency's internal buffering. |
| Documentation | 4/5 | The module docs are unusually complete and match the code, but they cite an `EP-26` that exists nowhere in the repository, call tokio Linux-only when it is a normal dependency, and `LogOpenError`'s "each variant holds an error kind" is imprecise. |
| Design intent | 5/5 | The code follows spec §18 and `design/audit-logging.md` closely: bootstrap resolution, activation switching, journal refusal, the shipped logrotate contract, `0640`/`0750` permissions, and the stop-on-first-failed-write rule all match. |

**Module overall:** 4.3/5 (mean of the seven axes).

## Assessment

Unit A16 is the service's audit transport: it installs one JSON Lines subscriber, caps noisy dependencies in their own layer, adds the constant envelope, writes through a verified directory descriptor or a held stdout, follows a `logrotate` rename by inode, and trips a latch that stops the service on the first failed write. Its strongest parts are the trust model (walk, `O_NOFOLLOW` open, `fstat` identity match, held directory descriptor, per-open file verification), rotation without a signal, torn-record repair, the independent dependency-cap layer, and the breadth of tests, including a whole-file hostile run and a destination-switch integration test. The implementation follows `design/audit-logging.md` closely. The weaknesses are small: the constant-field list is copied instead of derived, record atomicity depends on `tracing-subscriber` buffering each event and calling `write_all` once without a concurrency test, the approved log-directory path is written to `log_destination` without the non-ASCII escaping used for configured names, and the Container profile is untested while the design's envelope table still omits it. No secret disclosure, fail-open check, authorization weakness, or durable-data-loss defect was found in scope.

## Key findings

- **Low/confirmed — Envelope keys are duplicated (A16-01).** `RecordFormat::new` hard-codes `service`, `service_version`, `schema_version` and `deployment_profile` in a format string ([logging.rs](../../crates/iron-vault/src/logging.rs#L103)), while `audit::CONSTANT_FIELDS` is the published list used only to forbid event fields ([audit.rs](../../crates/iron-vault/src/audit.rs#L66)); the unit test checks each key but not that the envelope is exactly that list ([logging.rs](../../crates/iron-vault/src/logging.rs#L266)).
- **Low/confirmed — Record atomicity is an unstated dependency on `tracing-subscriber` buffering (A16-02).** `RecordWriter::write` treats one `Write::write` call as a whole record ([writer.rs](../../crates/iron-vault/src/logging/writer.rs#L63)) and `LogFile` locks per `append` ([log_file.rs](../../crates/iron-vault/src/logging/log_file.rs#L165)); this holds only because `fmt::Layer` formats into a thread-local buffer and issues one `write_all`, and no test exercises concurrent writers directly.
- **Low/confirmed — `log_destination` paths are not escaped like configured names (A16-03).** `LogDestination::Display` writes the path verbatim ([destination.rs](../../crates/iron-vault/src/logging/destination.rs#L50)) into `log_destination`/`previous_log_destination` ([audit.rs](../../crates/iron-vault/src/audit.rs#L146), [audit.rs](../../crates/iron-vault/src/audit.rs#L225)); a path containing a bidi/format character such as U+202E is valid for `LogDestinationSetting` (it rejects only `char::is_control`, [log_destination.rs](../../crates/iron-vault-policy/src/log_destination.rs#L96)) and can visually reorder the rendered line, unlike configured names that go through `display::escaped` ([audit-logging.md](../../design/audit-logging.md#L240)).
- **Low/confirmed — Container profile coverage and the envelope table diverge (A16-04, cross-cutting).** `DeploymentProfile::label` emits `container` ([deployment.rs](../../crates/iron-vault/src/deployment.rs#L106)) and the formatter writes it ([logging.rs](../../crates/iron-vault/src/logging.rs#L103)), matching `design/docker-compose.md` ([docker-compose.md](../../design/docker-compose.md#L61)) and the book ([audit-log.md](../../book/src/reference/audit-log.md#L29)); `design/audit-logging.md` still says only `protected` or `development` ([audit-logging.md](../../design/audit-logging.md#L121)), and the logging tests cover only Protected and Development ([logging.rs](../../crates/iron-vault/src/logging.rs#L321)).
- **Low/confirmed — Documentation drift in the module (A16-05).** The docs cite `EP-26`, which appears nowhere else in the repository ([logging.rs](../../crates/iron-vault/src/logging.rs#L25)); they say the writers use "rustix and tokio, which this crate depends on only on Linux" ([logging.rs](../../crates/iron-vault/src/logging.rs#L33)) although tokio is a normal dependency ([Cargo.toml](../../crates/iron-vault/Cargo.toml#L62)); and `LogOpenError`'s "each variant holds an error kind" ([destination.rs](../../crates/iron-vault/src/logging/destination.rs#L59)) is untrue for `Owner`, `Untrusted`, `UnsafeFile` and `AlreadyInstalled`.

## Remediation

[Detailed remediation guide](iron-vault-16-logging-remediation.md)
