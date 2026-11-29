# A5 — CLI shell and service startup

- Crate: `iron-vault`
- Review unit: `main.rs`, `serve.rs`, `cli.rs`, `cli/client.rs` and its tests, `cli/console.rs` and its tests, `cli/tests.rs`, `cli/completions.rs`, `cli/man_page.rs`, `cli/reference.rs`
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`module reviewer`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 5/5 | The CLI is a thin adapter over the admin protocol: one clap definition, a blocking exchange client and an owner-console abstraction; the service and its rules stay in the library, and no client module opens a vault, a TPM or policy. |
| Fit for purpose | 4/5 | The command surface, argument bounds, prompt/answer loop, timeouts, bundle streaming and startup order are complete and well tested; the gaps are the platform gating of `forget_machine`, the non-recursive development config directory and the exit-code contract below. |
| Parsimony | 4/5 | The design is small and direct; the price is the long block of repeated non-Linux stubs in `cli.rs`, which is mechanical but bulky. |
| DRY | 4/5 | Control-character filtering is copied four times and the non-Linux stubs repeat every signature; otherwise file reading, error mapping, prompting and the exit type are shared. |
| Performance/security | 4/5 | Secrets stay off argv, prompt values move through zeroizing buffers, reveals go only to `/dev/tty`, echo is guarded and reads are bounded; service error messages are printed unfiltered, and every frame allocates a fresh clearing buffer. |
| Documentation | 4/5 | Module docs, help text and the generated pages are unusually precise and both freshness tests pass; `EXIT_CODES`, the admin-protocol exit table and the `Exit` variant docs disagree about `init`, `import` and local failures. |
| Design intent | 4/5 | The implementation follows spec §5 and the admin-protocol CLI/client sections closely; the deviations are the exit-code statements and the platform gating, not the protocol behaviour. |

**Module overall:** 4.1/5 (mean of the seven axes).

## Assessment

Unit A5 is the owner-facing edge of the service: one clap definition for `serve` and the thin client commands, the blocking admin-socket client with its prompt/answer loop, the owner console with echo suppression, signal handling and terminal-only reveals, and the generated completions, man pages and book reference. The design is disciplined: every command is a thin adapter over the admin protocol, no argument carries a secret, prompt values move through zeroizing buffers, reveals go only to `/dev/tty`, labels and notices are stripped of control characters, and the console opens lazily so a scripted command touches neither stdin nor the terminal. The 169 `cli::` tests pass, including the generated man-page and CLI-reference freshness tests, and the module has no production `unwrap`, `expect` or `panic!`.

The weaknesses are localized. The `Exit`/`EXIT_CODES` documentation does not match `config check`, `init`, `import` and local write failures, and the admin protocol's exit table is staler still. `forget_machine` is the one client module not gated to Linux, so the binary's non-Linux stub path cannot compile. The development config directory is created non-recursively, unlike the state directory. Control-character filtering is copied four times, and service error messages are printed without it, unlike notices and labels. The recovery-key advice is armed only after the whole reveal, leaving a small signal window with a shown key and no guidance. Overall the shell is strong and close to its design; the exit-code contract and the platform gating are the fixes worth making first.

## Key findings

- **Medium/confirmed — The non-Linux build path stops at an ungated `forget_machine` module.** `mod forget_machine;` is unconditional ([cli.rs](../../crates/iron-vault/src/cli.rs#L46)), but the module imports `super::client` and `super::status` ([forget_machine.rs](../../crates/iron-vault/src/cli/forget_machine.rs#L12-L13)), which are declared only for Linux ([cli.rs](../../crates/iron-vault/src/cli.rs#L35), [cli.rs](../../crates/iron-vault/src/cli.rs#L69)); every other client module is gated and has a non-Linux stub, including `forget_machine`'s own ([cli.rs](../../crates/iron-vault/src/cli.rs#L822)).
- **Low/confirmed — Exit-code and precondition documentation is inconsistent.** `EXIT_CODES` says `import` exits 3 before connecting "when stdin is not a terminal or /dev/tty cannot be opened" ([cli.rs](../../crates/iron-vault/src/cli.rs#L93-L95)), but `import` checks only `/dev/tty` ([import.rs](../../crates/iron-vault/src/cli/import.rs#L25)) and supports piped answers, while `init` has the same `/dev/tty` pre-check ([init.rs](../../crates/iron-vault/src/cli/init.rs#L22)) and is omitted; the admin-protocol exit table omits both ([admin-protocol.md](../../design/admin-protocol.md#L1270)).
- **Low/confirmed — `Exit`'s variant docs no longer describe their uses.** `CommandError` is documented as "the service answered with an error" ([cli.rs](../../crates/iron-vault/src/cli.rs#L104)) but `config check` uses it for a locally invalid file ([config_check.rs](../../crates/iron-vault/src/cli/config_check.rs#L32)); `Unreachable` is documented as "no admin response came back" ([cli.rs](../../crates/iron-vault/src/cli.rs#L108)) but also covers missing terminals, a failed token write ([caller_token.rs](../../crates/iron-vault/src/cli/caller_token.rs#L46)) and an incomplete export.
- **Low/confirmed — Control-character filtering is duplicated four times.** [console.rs](../../crates/iron-vault/src/cli/console.rs#L362), [client.rs](../../crates/iron-vault/src/cli/client.rs#L377), [approver_list.rs](../../crates/iron-vault/src/cli/approver_list.rs#L21) and [recipient_list.rs](../../crates/iron-vault/src/cli/recipient_list.rs#L19) each implement `filter(|c| !c.is_control())`; a policy change must edit all four.
- **Low/confirmed — Service error messages bypass the control-character filter.** `service_error` interpolates the service's `message` verbatim ([client.rs](../../crates/iron-vault/src/cli/client.rs#L755)) and `fail` prints it, unlike notices, labels and login text ([console.rs](../../crates/iron-vault/src/cli/console.rs#L362), [client.rs](../../crates/iron-vault/src/cli/client.rs#L363)); a rogue or wrongly forwarded `--admin-socket` can inject terminal escapes, and a message with `\n` contradicts the book's "one line" ([errors.md](../../book/src/reference/errors.md#L16)).
- **Low/confirmed — The development config directory is created non-recursively.** `create_config_dir` calls the non-recursive `create_dir` ([serve.rs](../../crates/iron-vault/src/serve.rs#L124), [serve.rs](../../crates/iron-vault/src/serve.rs#L113)), while `create_state_dir` uses `.recursive(true)` ([serve.rs](../../crates/iron-vault/src/serve.rs#L136)); a fresh account without `$XDG_CONFIG_HOME`'s parent cannot start the development service, although the design says the development service creates the directory when missing ([config-approval.md](../../design/config-approval.md#L75)).
- **Low/likely — Recovery-key signal advice is armed only after the whole reveal.** `write_reveal` writes the key text and only then draws the QR code ([console.rs](../../crates/iron-vault/src/cli/console.rs#L386)), while `RecoveryKeyWatch::reveal` arms the advice after `console.reveal` returns ([init.rs](../../crates/iron-vault/src/cli/init.rs#L182)); a signal during the QR render leaves a shown key with `signal_advice()` still `None`, so the watcher exits without the required guidance ([admin-protocol.md](../../design/admin-protocol.md#L1349)). Cross-cutting with A6.

## Remediation

[Detailed remediation guide](iron-vault-05-cli-shell-remediation.md)
