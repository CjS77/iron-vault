# A16 — remediation guide

## Scope

The service's logging adapter: `crates/iron-vault/src/logging.rs` and `logging/{destination,log_file,log_stdout,switch,writer}.rs`, with the integration tests under `crates/iron-vault/tests/logging/`, `tests/log_destination_switch_linux.rs`, `tests/log_destination_reserved.rs` and `tests/hostile_log_file_linux.rs`. The unit covers JSON Lines formatting, the constant envelope, dependency caps, destination choice and the journal check, trusted-path verification of the log directory and file, append/rotation/permissions, stdout, the runtime destination switch, and the failed-write latch.

## Findings

### A16-01 — Envelope keys are duplicated instead of derived from `CONSTANT_FIELDS`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [logging.rs](../../crates/iron-vault/src/logging.rs#L103), [audit.rs](../../crates/iron-vault/src/audit.rs#L66), [audit/tests.rs](../../crates/iron-vault/src/audit/tests.rs#L78), [logging.rs](../../crates/iron-vault/src/logging.rs#L266)
- **What happens:** `RecordFormat::new` builds the constant-field text with a `format!` that names the four fields and their values by hand. `audit::CONSTANT_FIELDS` is the published list, but it is used only to reject events that also record one of those names; the formatter does not consult it. `a_record_is_one_json_line_with_the_constant_fields` asserts each key is present but not that the object's first keys are exactly `CONSTANT_FIELDS`, so a fifth constant added to the list (or a renamed one) can leave the formatter behind.
- **Why it matters:** The envelope is the one part of every record every reader depends on; an undocumented divergence between the two lists would change the published schema silently, and the existing tests would still pass.
- **Smallest fix:** In `RecordFormat::new`, build the prefix from a single table of `(name, rendered_value)` pairs and assert at construction that its names equal `audit::CONSTANT_FIELDS`; or add a unit test that captures one record and compares `record.as_object().keys().take(CONSTANT_FIELDS.len())` with `CONSTANT_FIELDS`.
- **Acceptance check:** `cargo test -p iron-vault logging::tests` with a test that fails if `CONSTANT_FIELDS` and the formatter's prefix disagree, including order.

### A16-02 — Record atomicity relies on `tracing-subscriber` buffering, with no concurrency test

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose (log integrity)
- **Evidence:** [writer.rs](../../crates/iron-vault/src/logging/writer.rs#L63), [log_file.rs](../../crates/iron-vault/src/logging/log_file.rs#L165), [switch.rs](../../crates/iron-vault/src/logging/switch.rs#L229), [logging.rs](../../crates/iron-vault/src/logging.rs#L176), [hostile_log_file_linux.rs](../../crates/iron-vault/tests/hostile_log_file_linux.rs#L670)
- **What happens:** `RecordWriter::write` treats each call as a complete record and returns `record.len()`, and `LogFile::try_append` takes the file mutex per `append`. That is correct with `tracing-subscriber` 0.3.23 because `fmt::Layer::on_event` formats into a thread-local `String` and calls `io::Write::write_all` once with the whole event. The property is an implementation detail of the pinned dependency: if a 0.3.x patch streams fragments, or a future `FormatEvent` writes piecewise, two threads can interleave fragments between two `LogFile` locks and produce invalid JSON Lines. `SwitchedWriter` would likewise split a record across two destinations. No unit test writes concurrently through one `LogFile`; the hostile test's concurrency is incidental.
- **Why it matters:** The audit log's line integrity is the basis for every collector and `jq` query; interleaving would silently corrupt records, while the latch would not trip because each fragment write succeeds.
- **Smallest fix:** Add a regression test that spawns several threads, each writing many short records through one `LogFile` (and through a `LogSwitch`), then asserts every line parses and the count matches. Optionally make the lock cover the record rather than the fragment: have `MakeWriter::make_writer` acquire the destination's mutex and hold it in the returned writer until drop, so the writer no longer depends on the layer's buffering.
- **Acceptance check:** The concurrency test passes on the pinned dependency; a simulated fragmented formatter (or a deliberately failing wrapper) leaves no partial line under the new locking arrangement, or the dependency version is pinned with a comment explaining the requirement.

### A16-03 — `log_destination` paths are not escaped for format characters

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Performance/security (log injection)
- **Evidence:** [destination.rs](../../crates/iron-vault/src/logging/destination.rs#L50), [audit.rs](../../crates/iron-vault/src/audit.rs#L146), [audit.rs](../../crates/iron-vault/src/audit.rs#L225), [log_destination.rs](../../crates/iron-vault-policy/src/log_destination.rs#L96), [audit-logging.md](../../design/audit-logging.md#L240)
- **What happens:** `LogDestination` formats a `Directory` with `path.display()` and the audit events stringify it into `log_destination` and `previous_log_destination`. `LogDestinationSetting` rejects control characters but accepts non-ASCII format characters such as U+202E; serde_json escapes control characters but leaves U+202E raw. The design sends caller-controlled values and configured names through `display::escaped` so that a format character cannot reorder what a reader sees, but the log-directory path, which the design calls the one path it logs, does not go through that escape.
- **Why it matters:** JSON structure is safe, but a terminal or log viewer can display a reordered `service.started`/`service.log-destination-changed` line, which is a visual spoofing surface in the audit trail. The path is owner-approved configuration, so the attack needs social engineering of an approval, not a caller request.
- **Smallest fix:** Build the `log_destination`, `previous_log_destination` and `config.check-failed` destination strings through the policy crate's `escaped` helper (exporting it if needed), or reject non-ASCII characters in `LogDestinationSetting` alongside control characters. Do not apply the escaping to `LogOpenError`'s diagnostic `Display`, which is an operator error, unless the same rule is intended there.
- **Acceptance check:** A unit test constructs `LogDestination::Directory("/srv/\u{202e}log")` (or the equivalent setting) and asserts the emitted field contains the escaped form, or that the setting is refused at validation; the existing hostile log test still passes.

### A16-04 — Container profile is untested, and the design's envelope table omits it

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation / design intent (cross-cutting with A7)
- **Evidence:** [logging.rs](../../crates/iron-vault/src/logging.rs#L103), [deployment.rs](../../crates/iron-vault/src/deployment.rs#L106), [logging.rs](../../crates/iron-vault/src/logging.rs#L321), [audit-logging.md](../../design/audit-logging.md#L121), [docker-compose.md](../../design/docker-compose.md#L61), [audit-log.md](../../book/src/reference/audit-log.md#L29)
- **What happens:** The formatter writes `deployment_profile` from `DeploymentProfile::label`, which returns `container` for a Container build, and other design/book pages say so. `design/audit-logging.md`'s record-shape table still lists only `protected` or `development`, and the logging unit tests exercise only those two values. The code matches the more specific docs; the normative table is stale.
- **Why it matters:** A reader implementing a collector from `audit-logging.md` can treat `container` as a schema violation, and no test pins the third value.
- **Smallest fix:** Change the table to `protected`, `development` or `container` and add a `capture_as(DeploymentProfile::Container, ...)` test asserting the field and the `service.started` label. This is the same plural-value issue reported as A7-09; the coordinator should merge the documentation edit.
- **Acceptance check:** `cargo test -p iron-vault logging::tests` includes a Container-profile record, and `design/audit-logging.md` no longer contradicts `design/docker-compose.md`.

### A16-05 — Documentation drift: `EP-26`, the tokio platform claim, and `LogOpenError`'s variant description

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [logging.rs](../../crates/iron-vault/src/logging.rs#L25), [logging.rs](../../crates/iron-vault/src/logging.rs#L33), [Cargo.toml](../../crates/iron-vault/Cargo.toml#L62), [writer.rs](../../crates/iron-vault/src/logging/writer.rs#L15), [destination.rs](../../crates/iron-vault/src/logging/destination.rs#L59)
- **What happens:** The module docs tell a future logging configuration to keep the dependency-cap layer, citing `EP-26`; that identifier appears nowhere else in the repository, so a reader cannot find the plan it refers to. The next comment says the log file and stdout writers use "rustix and tokio, which this crate depends on only on Linux"; tokio is a normal dependency (only its `rt`/`net`/`signal` features are Linux-gated) and `writer.rs` uses `tokio::sync::Notify` on every platform, while rustix is the Linux-only one. `LogOpenError`'s doc says "Each variant holds an error kind, never an `io::Error`", but `Owner` holds `ProfileError`, `Untrusted` holds `PathFailure`, `UnsafeFile` holds `FileProblem` and `AlreadyInstalled` holds `TryInitError`; only `Directory`, `File` and `Stdout` hold an `io::ErrorKind`.
- **Why it matters:** These are small statements but they are exactly the kind of stale rationale that misleads the next change, especially around why the modules are Linux-gated.
- **Smallest fix:** Replace `EP-26` with a repository reference or delete the ticket id; say that the writers use rustix (Linux-only) and the latch uses tokio's cross-platform `sync`; and reword `LogOpenError`'s doc to "no variant holds an `io::Error`, whose text can carry a path; the directory variants keep the path in a field of their own."
- **Acceptance check:** A read-through of the module docs and `cargo doc -p iron-vault --no-deps` with no stale references; no code change.

## Preservation checks

- **Dependency caps stay a separate layer.** `CAPPED_TARGETS` and `DEPENDENCY_CAP` cap `hyper`, `h2`, `http`, `reqwest`, `rustls`, `tokio_rustls` and `webpki` at `WARN`, with a TRACE default for everything else, and the tests prove a TRACE global level cannot lift the caps ([logging.rs](../../crates/iron-vault/src/logging.rs#L70), [logging.rs](../../crates/iron-vault/src/logging.rs#L200)). Any future verbosity setting must not replace this layer.
- **JSON Lines integrity.** `RecordFormat` reuses the JSON formatter's escaping, flattens the event, disables spans and `log_internal_errors`, and keeps the record on one line; keep the newline/control-character tests ([logging.rs](../../crates/iron-vault/src/logging.rs#L112), [logging.rs](../../crates/iron-vault/src/logging.rs#L298)).
- **Trusted log directory.** The walk with `lstat`, one `O_DIRECTORY | O_NOFOLLOW` open, the `fstat` `(dev, inode)` comparison against the walked leaf, the re-check against the opened metadata and the held descriptor are what stop a group-writable ancestor from redirecting the audit log; do not add a path-based reopen ([log_file.rs](../../crates/iron-vault/src/logging/log_file.rs#L65)).
- **Every file open is verified.** The first open and every rotation reopen `fstat` the new descriptor and require a regular file owned by the service account with no group/other write; `0640` is set by `fchmod` regardless of the unit's umask ([log_file.rs](../../crates/iron-vault/src/logging/log_file.rs#L190)).
- **Rotation without a signal.** The per-record `fstatat` with `AT_SYMLINK_NOFOLLOW`, creation when the name is missing, and the newline repair for a torn record must remain; they are what makes the shipped `nocreate`/`delaycompress` rule lossless ([log_file.rs](../../crates/iron-vault/src/logging/log_file.rs#L165), [design/audit-logging.md](../../design/audit-logging.md#L1097)).
- **Journal refusal fails closed.** `JOURNAL_STREAM` is read only to refuse, an unparseable or non-UTF8 value is treated as matching, and `precheck` runs the same check for a configured `stdout` ([log_stdout.rs](../../crates/iron-vault/src/logging/log_stdout.rs#L61)).
- **First failed write stops the service.** The writer is the only place that sees the error; the latch trips once, both writers share it, and the request server/admin server/`serve` loop refuse work and stop ([writer.rs](../../crates/iron-vault/src/logging/writer.rs#L28), [serve.rs](../../crates/iron-vault/src/serve.rs#L98)).
- **Switch order.** Entering Ready writes `service.log-destination-changed` to the old destination, switches, writes it again to the new one, and only then rebuilds listeners and publishes the snapshot; keep that order ([switch.rs](../../crates/iron-vault/src/logging/switch.rs#L202), [log_destination.rs](../../crates/iron-vault/src/service_context/log_destination.rs#L63)).
- **No `log` backend.** `tracing-log` stays off and `init` leaves `log::max_level()` at `Off`, so `reqwest` and `rustls` `log` records remain discarded; the test asserts it ([logging.rs](../../crates/iron-vault/src/logging.rs#L211)).

## Cross-references

- **A7-09** already reports the stale `deployment_profile` table and the unescaped provider text issue; A16-04 and A16-03 are the logging-side instances and should be merged by the coordinator.
- **A5/A9** own `serve::run`'s startup order, the stop future, and the config-check/activation sequence that calls `LogSwitch::switch`; the latch and switch behavior here depends on those call sites.
- **A17** owns the package's `LogsDirectory=` / `logrotate` ownership, which A16's `LogDir` rule and rotation checks assume.
- **A11/A13** own the caller-controlled values and upstream library errors whose redaction the whole-file hostile test verifies through this formatter.
