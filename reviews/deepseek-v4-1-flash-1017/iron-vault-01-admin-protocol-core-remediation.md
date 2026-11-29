# A1 — remediation guide

## Scope

The admin protocol's pure core and its Linux transport: `admin.rs`, `admin/protocol.rs`, `admin/protocol/{body,fields,tests}.rs`, `admin/{server,socket,principal,dispatch}.rs`. Covered behaviour: frame headers and bodies, canonical tag-length-value encoding, versioning, body and field bounds, unknown commands and tags, the one-exchange-per-connection server, peer-credential checking, socket binding and removal, prompt/answer and switch round trips, request/prompt/transfer deadlines, frame-cut handling and response delivery.

## Findings

### A1-01 — A frame the service cannot encode is silently written as nothing

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [server.rs](../../crates/iron-vault/src/admin/server.rs#L585) (`encoded`), [server.rs](../../crates/iron-vault/src/admin/server.rs#L467) (`send`/`write`), [server.rs](../../crates/iron-vault/src/admin/server.rs#L556) (`respond`), [server.rs](../../crates/iron-vault/src/admin/server.rs#L577) (`write_and_close`); trigger path [vault_change.rs](../../crates/iron-vault/src/service_context/vault_change.rs#L76) and [vault_change.rs](../../crates/iron-vault/src/service_context/vault_change.rs#L335), mapped at [replace.rs](../../crates/iron-vault/src/admin/replace.rs#L126)
- **What happens:** When `protocol::encode` returns a `FrameError`, `encoded` logs it, clears the buffer and returns an empty vector. `Exchange::write_until` then performs a zero-byte `write_all`, which succeeds and clears `frame_cut`; `Exchange::send` therefore reports success, and `respond`/`write_and_close` write no bytes at all before shutting down. For a response the peer sees EOF instead of the documented error response. For a prompt the peer sees nothing while the handler waits for an answer, and the exchange ends only at the prompt deadline or when the CLI closes; a notice is skipped silently and the command continues.
- **Why it matters:** The design promises one admin response carrying a stable code and a service-written message ([admin-protocol.md](../../design/admin-protocol.md#L1096)). An over-bound error message — plausible for `credential-in-use`, whose text joins one reason per affected route ([vault_change.rs](../../crates/iron-vault/src/service_context/vault_change.rs#L335)) — degrades to exit code `3` with no diagnosis instead of the code the CLI is supposed to print. An over-bound prompt label would likewise make the handler wait for an answer it never asked, holding the service-wide lock until the prompt deadline. The `encoded` comment's claim that "the peer then sees the connection close" ([server.rs](../../crates/iron-vault/src/admin/server.rs#L588)) is true only for the response path.
- **Smallest fix:** Make `encoded` return `Result<Zeroizing<Vec<u8>>, FrameError>`. In `send`, map the error to `ExchangeError::Unencodable` so a prompt/notice failure cancels the command immediately instead of waiting. In `respond`, if encoding a `AdminResponse::Error { code, .. }` fails, build a short fixed message with the same `code` and write that (a status report that does not fit must keep the documented close behaviour). Fix the comment.
- **Acceptance check:** Add a server test with a stub handler that returns an error whose message is one byte over the body bound; assert the peer decodes an `AdminResponse::Error` with the same code and a short message rather than EOF. Add a handler test that calls `exchange.prompt` with a label over the body bound and assert it receives `ExchangeError::Unencodable` without waiting for input. Keep a test that an over-bound `Status` response closes without a frame, as the design allows.

### A1-02 — `ErrorCode` rustdoc lags the design's error table

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L855) (`Busy`), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L879) (`UnlockDenied`/`UnlockFailed`/`UnlockedUnavailable`), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L888) (`PassphraseRejected`), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L896) (`CredentialInvalid`), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L905) (`CredentialInUse`), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L913) (`MemoryUnprotected`), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L927) (`RecoveryKeyInvalid`), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L937) (`UnlockRateLimited`), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L947) (`RecipientSetInvalid`/`RecipientInventoryDamaged`), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L958) (`ApproverSetInvalid`/`ApproverKindUnavailable`), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L989) (`NotImplemented`); normative rows at [admin-protocol.md](../../design/admin-protocol.md#L1103)
- **What happens:** The comments omit `recovery unlock` from nine codes, omit `replace`/`rm` from `CredentialInvalid` and `login`/the client-record case from `CredentialInUse`, omit `export` from `ApproverSetInvalid` and the helper-refusal case from `ApproverKindUnavailable`, retain the obsolete "`login`: this service does not carry the command out yet" for `NotImplemented` even though `login` is implemented and the design says no command answers the code, and say `import` and `export` both raise `Busy` for another import's slot although only `import` takes that slot. The design table and the book's `unlock --recovery` section are the accurate lists.
- **Why it matters:** `cargo doc` is the API reference for handler authors and CLI maintainers. A new handler can map a recovery-unlock refusal to the wrong code, or believe `login` still answers `not-implemented`, from the only comment on the variant.
- **Smallest fix:** Rewrite the affected doc comments to mirror the design table rows for codes 6, 14–18, 21, 24, 27, 30, 34, 38–39, 42, 44 and 53. This is prose only; no behaviour changes.
- **Acceptance check:** Compare every `ErrorCode` comment with the design table row for the same number; `rg` for `recovery unlock` in `protocol.rs` should find each code the design lists for it. There is no test for prose; record the manual check in the review.

### A1-03 — A success body naming `rm` decodes as `unknown-command`

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [body.rs](../../crates/iron-vault/src/admin/protocol/body.rs#L438) (`decode_success`), [body.rs](../../crates/iron-vault/src/admin/protocol/body.rs#L489) (catch-all), [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L322) (`Rm = 11`), [body.rs](../../crates/iron-vault/src/admin/protocol/body.rs#L121) (comment), [tests.rs](../../crates/iron-vault/src/admin/protocol/tests.rs#L950) (test); design rule at [admin-protocol.md](../../design/admin-protocol.md#L915)
- **What happens:** A success body naming command 11 (`rm`, which has no result) returns `FrameError::UnknownCommand(11)`. The command is known; the design names both a resultless command and an unknown command as errors. Separately, `decode_request` claims an unknown command is reported "even when the arguments after it are malformed", but `fields::parse` runs before the command is read, so a truncated or out-of-order body returns `TruncatedField` or `TagOutOfOrder`; the test named "whatever follows" only supplies a well-formed extra field.
- **Why it matters:** A service bug that names `rm` in a success body is reported to the owner as `unknown-command`, which reads as a CLI/service version mismatch rather than a malformed frame, and the comment/test overstate the precedence guarantee for future decoders.
- **Smallest fix:** Handle `COMMAND_RM` in `decode_success` by returning a typed error (a dedicated `FrameError::CommandWithoutResult(u16)` if a new variant is acceptable, otherwise `InvalidValue(TAG_COMMAND)`), and change the `decode_request` comment to say the unknown command is reported once the body parses as fields. Rename the test and add a truncated-body case that asserts the parse fault wins.
- **Acceptance check:** A new test decodes `raw(1, 4, field(1, &[0, 11]))` and asserts the chosen error, not `UnknownCommand(11)`. A second test sends an unknown command with a truncated field and asserts `TruncatedField`, documenting the precedence.

### A1-04 — The stable error table is duplicated

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L844) (the enum), [body.rs](../../crates/iron-vault/src/admin/protocol/body.rs#L513) (`error_code`'s array), [tests.rs](../../crates/iron-vault/src/admin/protocol/tests.rs#L214) (`error_code` strategy)
- **What happens:** Every one of the 62 error variants appears once as an enum discriminant and again in `body::error_code`'s hand-written array, in order. The array is the wire decoder; the enum is the encoder. Adding or renumbering a code requires both edits. The property test that generates every variant and round-trips it catches a divergence at test time, but not at compile time.
- **Why it matters:** A missing or misplaced entry makes a code the service just sent decode as `UnknownErrorCode` on the CLI, turning a useful error into a failed exchange. Duplicated tables also make a renumbering error easy.
- **Smallest fix:** Move the list next to the enum as `pub(crate) const ALL: [ErrorCode; 62]` and have `error_code` look up `ALL.get(usize::from(number).checked_sub(1)?)`. Add a test asserting `ALL` is ordered so that `ALL[i] as u16 == i + 1` and `ALL.len()` equals the largest discriminant; the enum discriminants remain the only place the numbers are written. If compile-time enforcement is wanted, define the enum and `ALL` from one macro.
- **Acceptance check:** `error_code` contains no `ErrorCode::` arms; the existing property test and the new ordering/length test pass; the decoder no longer keeps a second list.

## Preservation checks

- **Canonical encoding.** Tags must be strictly ascending; duplicates and out-of-order tags are refused ([fields.rs](../../crates/iron-vault/src/admin/protocol/fields.rs#L31)); re-encoding an accepted frame reproduces its bytes (property tests at [tests.rs](../../crates/iron-vault/src/admin/protocol/tests.rs#L636) and [tests.rs](../../crates/iron-vault/src/admin/protocol/tests.rs#L653)).
- **Header order and incremental reads.** Version, then kind, then length are checked before any body byte ([protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L1375)); a partial frame yields `NeedMore(n)` and the transport reads no further than `n` ([server.rs](../../crates/iron-vault/src/admin/server.rs#L521); tests at [tests.rs](../../crates/iron-vault/src/admin/protocol/tests.rs#L897) and [tests.rs](../../crates/iron-vault/src/admin/protocol/tests.rs#L909)).
- **Bounds.** `MAX_BODY_LEN` 65 536, `MAX_CONFIG_LEN` 61 440, 32 origins, 253-byte hosts, 64 scopes, 255-byte scopes and 16 KiB provider definitions are enforced by the codec ([protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L83)).
- **Secret frames.** `OwnerInput`, `RevealedSecret` and `caller-token`'s result have redacted `Debug`, clearing buffers and compile-time no-`Clone`/`Display`/serde assertions ([protocol.rs](../../crates/iron-vault/src/admin/protocol.rs#L607), [body.rs](../../crates/iron-vault/src/admin/protocol/body.rs#L245), [secret_types_tests.rs](../../crates/iron-vault/src/secret_types_tests.rs#L21)); no `FrameError` carries body bytes ([tests.rs](../../crates/iron-vault/src/admin/protocol/tests.rs#L1011)).
- **Exchange limits.** Peer check before read ([server.rs](../../crates/iron-vault/src/admin/server.rs#L191)), at most four exchanges, 30 s request, 5 min prompt and 10 min transfer deadlines, one prompt deadline across switches, and the frame-cut rule that no later frame follows a partial write ([server.rs](../../crates/iron-vault/src/admin/server.rs#L48), [server.rs](../../crates/iron-vault/src/admin/server.rs#L477)).
- **Socket binding.** Stale-file ownership check, mode `0600` before `listen`, `lstat` verification and dev/ino-checked removal ([socket_file.rs](../../crates/iron-vault/src/socket_file.rs#L121)); the integration tests in `crates/iron-vault/tests/lifecycle/admin_socket.rs` and `bundle_transfer.rs` pin these behaviours.

## Cross-references

- **A2** (`iron-vault-02-admin-protocol-commands.md`) owns the command-specific codecs used here and the `status`/`list` result encoders; its status findings are the context for the design's status-close exception to A1-01. Its DRY finding about the duplicated one-byte length writer is separate from A1-04.
- **A3** (`iron-vault-03-admin-credential-commands.md`) owns the handlers that build the long `credential-in-use` messages; bounding those messages there is an alternative to A1-01's response fallback, and the two fixes should be coordinated.
- **A10** (`iron-vault-10-state-serving-listeners.md`) owns `AdminOperation` and the state gate; `AdminCommand::operation` maps every command onto exactly one class, and the production handlers apply those classes inline.
- **IT3** (`iron-vault-20-it-lifecycle.md`) owns the admin socket and bundle-transfer integration tests that exercise the transport.
- **A16** (`iron-vault-16-logging.md`) owns `LogFailure`, which `AdminServer::with_log_failure` consults before dispatch.
