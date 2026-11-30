# Migration authorization

How the service checks that the owner authorizes a migration before `export` writes a migration bundle or `recipient
add` rewraps the vault identity for a destination (specification
[§16](iron-vault-specification.md#16-administration-recovery-and-migration),
[§19](iron-vault-specification.md#19-v0-user-acceptance), §16). It covers the challenge the service issues,
how the owner proves authority over the vault identity, what the proof authorizes, and how the admin exchange and the
audit log show it. Terms follow the [glossary](glossary.md). The commands that consume an authorization are designed
by their own epics: `export` (EP-30), `recipient add` (EP-28) and the TPM approval-key PIN method (EP-33).

Three rules drive the design:

- **Only an enrolled factor, proved now, authorizes.** An unlocked vault, an authenticated admin connection, an
  earlier unlock or a newly chosen export passphrase never does
  ([§16](iron-vault-specification.md#16-administration-recovery-and-migration)). Otherwise malware with an admin
  connection could export every credential under a passphrase it chose (§16).
- **An authorization covers one pending migration.** It is bound to the vault, the operation and the destination
  recipient, and it is used once, before it expires.
- **The service runs the proof itself.** It issues the challenge, asks for the input, starts any hardware proof and
  verifies the result. The CLI only relays prompts and input ([§5](iron-vault-specification.md#5-service-and-cli-separation-of-concerns)).

## The v0 method: the vault passphrase

The vault passphrase, the vault-unlock `Passphrase`, is the source-owner method every vault has. The other v0 method is
a `tpm` approver's PIN ([Source-owner method](#source-owner-method)). Inside one exchange the service:

1. sends a secret prompt, `Vault passphrase`, the label `unlock` uses, since it asks for the same secret;
2. reads `operational.age` and `identity.age` from disk, opens the passphrase envelope with the passphrase, and unwraps
   the identity envelope with the operational identity;
3. compares the unwrapped vault identity's public key with that of the vault identity it holds;
4. drops the passphrase, the owner input it came from, the operational identity and the unwrapped vault identity.
   Each clears itself on drop.

The check runs on the blocking pool, as `unlock` does, because scrypt holds a thread for about a second. The store
provides it as `verify_vault_passphrase`.

Nothing held in memory counts. The service does not ask whether it holds a vault identity, or whether some earlier
`unlock` succeeded: it opens the envelopes on disk again with what the owner just typed. Step 3 is what makes the
proof about *this* vault. Envelopes from another vault, opened with that vault's passphrase, unwrap cleanly but yield
another identity. Someone who could write the state directory could otherwise plant a pair made under a passphrase
they know.

Empty or non-UTF-8 input cannot be the passphrase and is refused as a wrong one. There is no second try in the same
exchange.

**Owner decision: the vault passphrase, not the approval passphrase.**
[§16](iron-vault-specification.md#16-administration-recovery-and-migration)'s method table asks the owner to
"re-enter the original source-vault passphrase", verified "against the existing enrolled identity envelope". The
approval passphrase is the right factor for config and credential changes
([owner presence](credential-commands.md#owner-presence)). Authority over the vault identity itself belongs to the
factor that unwraps it. The two passphrases are separate types, so the approval passphrase cannot be passed where the
vault passphrase is expected.

## Migration operation

A migration operation is what an authorization permits. There are two, the two paths of
[§16](iron-vault-specification.md#16-administration-recovery-and-migration):

| Operation | Label | Destination recipient | Consumed by |
|---|---|---|---|
| `Export` | `export` | none: the migration bundle is protected by the export passphrase chosen after authorization | `export`, before it takes its snapshot |
| `AddRecipient(RecipientKey)` | `add_recipient` | the recipient key to be enrolled in the identity envelope | `recipient add`, before it rewraps `identity.age` |

The destination of `AddRecipient` is part of the operation, so an authorization to add one recipient never adds
another. `Export` names no destination, because the export passphrase is chosen only after authorization and is never
evidence of authority.

## Migration challenge

The service issues a migration challenge after it has shown its summary and just before it prompts. The challenge
holds:

| Field | Value |
|---|---|
| Vault ID | the vault ID of the vault the service holds |
| Operation | the migration operation, with its destination recipient when there is one |
| Nonce | 32 bytes from the operating system's random source |
| Issued at | the monotonic clock when the challenge was issued |
| Expires at | issued at plus the challenge lifetime, 2 minutes |

The clock is monotonic, so changing the wall clock can neither extend nor shorten a challenge. Two minutes covers the
vault passphrase prompt, the scrypt check and, for `export`, the export passphrase prompts that follow before the export
starts. When the random source fails, no challenge is issued and the command ends with `migration-unavailable`.

### Binding digest

The binding digest is BLAKE2b-256, unkeyed with a 32-byte output, personalized with `iv-migration-v1` (15 bytes), of
the challenge's canonical encoding. The encoding uses the conventions of
[the record payload](storage-formats.md#conventions): big-endian unsigned integers, and a field is a `u64` byte length
followed by its bytes.

| Size | Content |
|---|---|
| 16 | Vault ID: the 16 bytes of the version 4 UUID, in the order its hyphenated text shows them |
| 1 | Operation tag: `01` export, `02` add recipient |
| var | Destination: a field holding the destination recipient key's canonical `age1…` text; zero length for export |
| 32 | Nonce |
| 8 | Issued at: `u64` milliseconds from the service's clock origin, an instant fixed when the service starts |
| 8 | Expires at: `u64` milliseconds from the same origin |

The persona separates this digest from every other BLAKE2b use in the service. Its `v1` versions the encoding, so a
change to the layout takes a new persona. The times are meaningful only inside the process that issued the challenge,
which is the only process that ever verifies it.

A source-owner method that signs proves the challenge by signing its [migration proof
payload](tpm-approval-signer.md#what-the-helper-signs): magic `IVMA`, a format version and the binding digest, never the
bare digest, so a signature over a challenge can never be read as one over 32 bytes of some other structure. The TPM
approval key signs it, and the service verifies the signature against the pinned key. The passphrase method has nothing
to sign.
Its binding comes from the service: the challenge it proves is the one the service took out of the pending slot by its
binding digest, and the authorization it yields carries that challenge.

### Lifetime

The service holds at most one pending challenge, in one slot. Issuing a challenge while one is pending is refused with
`busy`, expired or not, until the exchange that issued it ends. Issuing never replaces a pending challenge, because that
would retire the challenge of an owner still typing at a prompt. The commands that consume an authorization hold the
service-wide lock from before their summary until their response (see [Admin exchange](#admin-exchange)), so a second
migration exchange is refused `busy` before it reaches the slot. The slot's own refusal is a second guard.

When the owner input arrives, the service takes the challenge out of the slot, naming it by its binding digest. The
slot must hold exactly that challenge, unexpired. Only then does the method run. An expired challenge is refused before
any scrypt work, so no passphrase is ever checked against one. Taking it is what makes a challenge single-use: once
taken, the slot is empty, whether the method then proves it or refuses.

A challenge is therefore retired:

- when the method's proof succeeds, and the challenge moves into the authorization;
- when the method refuses, or the check cannot run;
- when the prompt gets no owner input (cancelled);
- when it is taken after its expiry;
- on `lock`, whose path empties the slot, and which cancels the prompt that was waiting;
- when the exchange that issued it ends, however it ends.

No challenge is ever verified twice, and none outlives its exchange.

## Migration authorization

A migration authorization is the proof that the owner authorized one migration operation. Only the migration
authorization module constructs one, from a challenge that a source-owner method has just proved. It holds that
challenge, and with it the binding digest. It is move-only: not `Clone`, not `Copy`, never serialized, and never stored
in the service context. Its `Debug` output shows only the operation and the expiry.

The operation that needs it consumes it, at the moment the operation starts:

- `export` just before it takes its snapshot under the write lock;
- `recipient add` just before it rewraps `identity.age`.

Consuming it checks that the vault ID, the operation and the destination recipient are the consuming operation's own,
and that the challenge's expiry has not passed. A mismatch is refused as `binding_mismatch` and an expired proof as
`expired`, both with `migration-denied`, and recorded after the proof's `migration.authorized` (see
[Audit events](#audit-events)). For an expired proof the owner runs the command again, which issues a new
challenge and asks again: §16 step 1, "if the authorization expires before export begins, repeat the check"
([open question 2](#open-questions)).

The authorization holds no reference to the service and does not notice a `lock` itself. A `lock` cancels the
exchange at its next prompt, and the authorization drops with it, unused. Before it consumes the authorization, the
command checks that the service is still in the state and at the check generation it recorded when it took the
service-wide lock, as `replace` does ([order of steps](credential-commands.md#order-of-steps), step 8), and answers
`wrong-state` otherwise.

A command that needs authorization cannot be written without one: the operation takes the authorization by value, and
the type has no other constructor. That is how a missing authorization fails.

## Source-owner method

A source-owner method is a way to prove authority over the vault identity through a factor already enrolled for this
vault. It is a trait, so `export` and `recipient add` do not depend on which factor the owner uses. Each method gives:

- `label`, a stable label recorded in the audit events' `method` field;
- `approver`, the pinned approver whose key proves the challenge, recorded as `approver_id`, or none for a method that
  uses no approver's key;
- `attempt_limited`, whether the passphrase attempt limit bounds the method. Only the vault passphrase is bounded by it;
- `prove`, which takes the challenge and the owner's input and either succeeds or refuses. It refuses with an owner
  refusal (a wrong secret or PIN, or a factor that is not this vault's), as unavailable (the factor cannot be checked),
  or, for the TPM method, as locked out.

A method does not supply its prompt. The admin exchange that `export` and `recipient add` share builds it, with the
label for the method it is asking, and always makes it secret.

| Method | Label | Phase | The service proves the challenge by |
|---|---|---|---|
| Vault passphrase | `vault_passphrase` | v0 | opening the envelopes from disk with the typed passphrase ([above](#the-v0-method-the-vault-passphrase)) |
| TPM approval-key PIN | `tpm_pin` | v0, for each `tpm` approver | having the TPM signing helper sign the challenge's migration proof payload (`IVMA`) with the approver's key under the typed PIN, then verifying the signature against the pinned key ([tpm-approval-signer.md](tpm-approval-signer.md#migration)) |
| YubiKey touch | `yubikey_touch` | the hardware-key phase | a fresh touch on the enrolled key for this challenge, plus any PIN its policy requires |

The service starts and verifies every hardware proof itself. A signature over another digest, an earlier touch or a
cached PIN proves nothing. The TPM's unattended unwrap of the vault identity is not a method: it shows the machine
started, not that the owner is present.

These do not authorize a migration: the recovery key, which §16 keeps for loss rather than listing as a migration
factor; the approval passphrase; an earlier unlock or migration authorization; an admin connection; and the export
passphrase. The recovery key does lead to a migration in two steps: a [recovery unlock](recovery-unlock.md#approval)
sets a new vault passphrase, and that passphrase then authorizes `export` and `recipient add`. That grants nothing the
key does not give already, since it opens the vault identity on its own ([open question 10 in
recovery-unlock.md](recovery-unlock.md#open-questions)). When a vault has more than one method, step 6 of the
[admin exchange](#admin-exchange) asks them in a switchable prompt: the vault passphrase first, then each `tpm` approver
([tpm-approval-signer.md](tpm-approval-signer.md#migration)).

The TPM method's refusals are `wrong_pin` (`migration-denied`) when the TPM refuses the PIN, `tpm_locked_out`
(`tpm-locked-out`, 51) when the TPM is in lockout or the helper's reserve withheld the try, and `unavailable`
(`migration-unavailable`) for any other helper status, with a message naming the status. An answer that is empty, not
UTF-8 or shorter than an enrolled PIN is a wrong PIN and never reaches the TPM. The PIN is never cached: the service derives the authorization value,
uses it for this one proof and drops it.

A hardware device's own lockout applies as the device enforces it, such as the TPM's dictionary-attack protection
for the approval key ([§12](iron-vault-specification.md#12-configuration-approval-and-reload)) and its
dictionary-attack state across power loss ([§15](iron-vault-specification.md#15-service-states-and-errors)). The
service adds no limit of its own for a device. The TPM signing helper's [lockout
reserve](tpm-approval-signer.md#lockout-reserve) is not such a limit: it reads the device's own counter and withholds
the tries that belong to the TPM's other users, and what it withholds the device restores. The vault passphrase has
the [attempt limit](#passphrase-attempt-limit) below; a wrong PIN does not count toward it, and a proof by PIN does not
reset it.

## Passphrase attempt limit

Guessing the vault passphrase is bounded in v0 by a limit that counts consecutive owner failures and refuses further
attempts for a growing cooldown. The glossary calls it the *passphrase attempt limit*. Each guess already costs an
scrypt run at the vault's work factor (2^18, about half a second to a second and 256 MiB of memory), and exchanges run
one at a time ([Admin exchange](#admin-exchange)); the limit makes sustained guessing impractical on top of that.

| Constant | Value | Meaning |
|---|---|---|
| threshold | 5 | consecutive failures after which attempts are refused |
| base cooldown | 30 seconds | the cooldown after the fifth failure |
| cap | 15 minutes | the longest cooldown |

The cooldown after the *n*th consecutive failure, for *n* of 5 or more, is the base cooldown doubled *n* - 5 times,
capped: 30 s, 1 min, 2 min, 4 min, 8 min, then 15 min for every further failure. It runs from the failure. Fewer than 5
consecutive failures never limit.

- **What counts.** Only an owner refusal of the vault passphrase: `wrong_passphrase` and `not_this_vault`. A
  `wrong_pin` is the TPM's to count, not this limit's. An `unavailable` check, a `cancelled` prompt, a `lock` and a
  refusal for `rate_limited` itself do not, because none shows a wrong guess. `expired`, `not_pending` and
  `binding_mismatch` follow a proof and are not guesses.
- **What resets it.** A vault passphrase success, and a restart. A proof by TPM PIN leaves the count as it is. The count
  is held in memory, and `lock` does not clear it: otherwise a guesser could `lock` after every fourth failure.
- **When it is checked.** At step 6, before the `Vault passphrase` prompt, so a limited owner is not asked to type it:
  during a cooldown the prompt leaves the vault passphrase out and asks only the `tpm` approvers, if any. With none, the
  exchange retires its challenge, records `migration.authorization-refused` with `rate_limited` and ends with
  `migration-rate-limited`. The message and the record carry `retry_after`, the seconds left in the cooldown, rounded up
  to a whole second. It is checked again just before the passphrase is tested.
- **One count for every vault passphrase prompt.** `unlock` asks for the same secret, so a limit on migration alone
  would slow no one: a guesser could `lock` the service and guess through `unlock`. The count lives in the service
  context, not in the migration slot, so `unlock` shares it. Failures at either prompt add to the one count, and a
  success at either clears it. `unlock` checks the limit after its state, initialization and memory checks and before
  its prompt, and again under the context's mutex before it tests the passphrase, so two concurrent unlocks cannot both
  test one. A limited `unlock` ends with `unlock-rate-limited`, whose message gives the seconds left, and the service
  stays Locked. Only a wrong passphrase, including empty or non-UTF-8 input, counts as an `unlock` failure; an
  unreadable envelope, an interrupted open, a cancelled prompt and a refusal for state, initialization or memory do
  not. An open of the vault clears the count even when the config check then leaves the service Unavailable.
- **Visible.** Every refused attempt is a WARN audit record: `migration.authorization-refused` with `wrong_passphrase`
  here, `vault.unlock-refused` for `unlock`.
- **Not the recovery key's.** A [recovery unlock](recovery-unlock.md#attempt-limit) neither adds to this count nor is
  refused by its cooldown; it has a recovery key attempt limit of its own, and its success clears both.

Whether the limit is configurable is not decided; v0 fixes the constants.

## Admin exchange

`export` and `recipient add` each run migration authorization as one step of their own exchange. Their other steps are
their epics'. In order:

| Step | What the service does | Refusal |
|---|---|---|
| 1 | It is in a state the command allows, holding the vault identity; the arguments follow their rules | `wrong-state`, the command's own |
| 2 | Try the service-wide lock, and record the state and the check generation | `busy` |
| 3 | The command's own checks, such as that the destination recipient is not already enrolled | the command's own |
| 4 | The command's summary, as one or more notices | |
| 5 | Issue the migration challenge, recorded as `migration.challenge-issued` | `busy`, `migration-unavailable` |
| 6 | A secret prompt, switchable between the [methods this install can ask](#which-method-is-asked) | `migration-rate-limited` or `migration-unavailable` (no method can be asked), none (cancelled), `migration-unavailable` (a `lock`) |
| 7 | Take the challenge out of the slot and run the method the owner answered; on success, `migration.authorized` | `migration-denied`, `migration-unavailable`, `tpm-locked-out` |
| 8 | The command's own prompts: for `export`, the export passphrase and its repeat | the command's own; `migration-unavailable` for `export` when a `lock` cancels either prompt |
| 9 | The service is still in the recorded state and check generation; consume the authorization | `wrong-state`, `migration-denied` |
| 10 | The operation | the command's own |

**The service-wide lock is held from step 2 to the response, prompts included,** as `replace` and `rm` hold it. The
summary therefore stays true until the operation, and the challenge in the slot always belongs to the one exchange
that can take it. A `lock` cancels the exchange at any of its prompts. The service context hands out the lock as a
`MigrationSession` (`ServiceContext::begin_migration`, step 2), which the authorization step requires and whose drop
retires any pending challenge, so a dropped exchange leaves none behind.

**The summary names what the challenge binds:** the operation, the vault ID and the destination recipient when there
is one. It also says which factor is asked for, naming the method step 6 asks first (`the TPM approval PIN for
"<label>"` when that is a `tpm` approver), and for `export` that a new export passphrase follows. The command
writes the rest. For example:

```text
export the vault
  vault: 2a682de7-b14d-4900-9ea9-0c968e1a6589
  authorize with: the vault passphrase
  then: a new export passphrase to protect the migration bundle
```

```text
add a recipient to the vault
  vault: 2a682de7-b14d-4900-9ea9-0c968e1a6589
  recipient: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
  authorize with: the vault passphrase
```

There is no separate `Type yes` confirmation. As with owner presence, typing the vault passphrase or PIN after the
summary is the confirmation, and cancelling the prompt declines.

### Which method is asked

Step 6 asks one secret prompt that the owner may switch between every source-owner method this install can ask, under
one prompt deadline, as at the [approver prompt](approval-signers.md#approver-order):

1. the vault passphrase (`Vault passphrase`), while `operational` is enrolled and the attempt limit is not in a
   cooldown. In v0 the [independence rule](recipients.md#independence-rule)'s part 2 keeps `operational` enrolled, so
   only a cooldown leaves it out;
2. then each `tpm` approver the [approver order](tpm-approval-signer.md#prompt-and-proof) can ask, in that order
   (`TPM approval PIN for "<label>"`). One with no `.tpm` file, or any while the helper socket is missing, is left out.

The prompt is switchable when more than one method is left. When none is left, the exchange retires its challenge and
ends with `migration-rate-limited` if the vault passphrase was left out for a cooldown, and `migration-unavailable`
otherwise. The vault passphrase comes first because every vault has it, and because a wrong one costs the owner a
cooldown of their own, while a wrong PIN spends a try of the TPM's counter, shared with the whole machine. A wrong answer
ends the exchange; the service never moves on to another method. The approval passphrase is never offered.

Only after step 7 succeeds does `export` ask for the export passphrase
([§16](iron-vault-specification.md#16-administration-recovery-and-migration): "only after this source-owner check
succeeds may the service accept a new passphrase"). The owner never types the new passphrase into an exchange that has
not been authorized.

### Error codes

Three codes join the [admin protocol's table](admin-protocol.md#admin-response-error-kind-5), numbered 28, 29 and 33. A
TPM lockout at step 7 is `tpm-locked-out` (51, [tpm-approval-signer.md](tpm-approval-signer.md#prompt-and-proof)).

| Code | Name | Meaning |
|---|---|---|
| `28` | `migration-denied` | `export`, `recipient add`: migration authorization was refused: the vault passphrase or TPM approval PIN was wrong, the envelopes it opened are not this vault's, or the authorization expired, was already used or is for another operation; nothing was exported or rewrapped |
| `29` | `migration-unavailable` | `export`, `recipient add`: migration authorization could not be checked: an envelope could not be read or opened for a reason other than the passphrase, the TPM signing helper refused for a reason other than the PIN or a lockout, the random source failed, no method could be asked, or a `lock` cancelled the command at its authorization prompt (for `export`, also at either export passphrase prompt; for `recipient add --recovery`, also at the recovery key confirmation); nothing was exported or rewrapped |
| `33` | `migration-rate-limited` | `export`, `recipient add`: too many wrong vault passphrases in a row; the [attempt limit](#passphrase-attempt-limit) refused the attempt before any prompt, and the message gives the whole seconds to wait; nothing was exported or rewrapped |

The messages are fixed phrases, apart from the seconds to wait, and none holds owner input. Each refusal ends the exchange as follows:

| Refusal | When | The exchange ends with |
|---|---|---|
| `wrong_passphrase` | the passphrase does not open `operational.age`, or the input is empty or not UTF-8 | `migration-denied` |
| `not_this_vault` | the envelopes opened, to a vault identity other than the one the service holds | `migration-denied` |
| `expired` | the challenge was taken, or the authorization consumed, after its expiry | `migration-denied` |
| `not_pending` | the slot does not hold the challenge: it was already taken or retired | `migration-denied` |
| `binding_mismatch` | the consuming operation's vault ID, operation or destination is not the authorization's | `migration-denied` |
| `wrong_pin` | the TPM refused the PIN, or the input is empty, not UTF-8 or shorter than an enrolled PIN | `migration-denied` |
| `tpm_locked_out` | the TPM is in lockout, or the helper's lockout reserve withheld the try | `tpm-locked-out` |
| `unavailable` | an envelope could not be read or opened for a reason other than the passphrase; the TPM signing helper answered another status, or its signature does not verify against the pinned key; or no method could be asked | `migration-unavailable` |
| `rate_limited` | the attempt limit is in a cooldown; no prompt was sent | `migration-rate-limited` |
| `locked` | a `lock` cancelled the command at its authorization prompt | `migration-unavailable` |
| `cancelled` | the prompt got no owner input: the CLI closed, the connection failed, the prompt deadline passed, or the answer was not owner input | as for any prompt without owner input ([prompts](admin-protocol.md#admin-socket)): no response, `unexpected-frame` (code 4) for a well-formed frame out of turn, or the error an undecodable answer maps to |

`not_pending` and `binding_mismatch` cannot be reached through a command, which issues and consumes its own
challenge. They exist so that a defect fails closed and so that the release checks can drive them. Neither is a reason
to try again.

## Audit events

These are audit events in the audit log, catalogued in [audit-logging.md](audit-logging.md#catalogue). None carries
owner input.

| Event | Level | When | Fields |
|---|---|---|---|
| `migration.challenge-issued` | INFO | a migration challenge was issued (step 5) | `operation`, `method`; `destination_recipient` for `add_recipient` |
| `migration.authorized` | INFO | a source-owner method proved the challenge (step 7) | `operation`, `method`; `approver_id` for `tpm_pin`; `destination_recipient` for `add_recipient` |
| `migration.authorization-refused` | WARN | the challenge was refused or its prompt cancelled (steps 6–7), or the authorization was refused when consumed (step 9) | `operation`, `method`, `refusal`; `approver_id` for `tpm_pin`; `destination_recipient` for `add_recipient`; `retry_after` for `rate_limited` |

| Field | Type | Form |
|---|---|---|
| `operation` | string | `export` or `add_recipient` |
| `method` | string | A source-owner method's label: `vault_passphrase` or `tpm_pin`. `migration.challenge-issued` names the method asked first; the closing record names the one the owner answered, or the one asked first when none was answered |
| `approver_id` | string | For `tpm_pin`, the `tpm` approver whose PIN was typed, as a hyphenated UUID |
| `destination_recipient` | string | The destination recipient key's `age1…` text, which is public |
| `refusal` | string | One of the refusal labels [above](#error-codes) |
| `retry_after` | integer | Whole seconds left in the attempt limit's cooldown, rounded up |

The records of one exchange follow two rules, so the log shows how each attempt ended:

- **One closing record per challenge.** Each `migration.challenge-issued` is followed by exactly one closing record
  for steps 6 and 7: `migration.authorized`, or `migration.authorization-refused` with `wrong_passphrase`,
  `not_this_vault`, `wrong_pin`, `tpm_locked_out`, `expired`, `not_pending`, `unavailable`, `rate_limited`, `locked` or `cancelled`.
- **At most one consume-time refusal, after `migration.authorized`.** Consuming the authorization at step 9 adds
  either nothing or one `migration.authorization-refused` with `expired` or `binding_mismatch`. It never follows a
  refused challenge, and those two labels are the only ones it uses.

`migration.authorized` records the proof, not the migration. A consumed authorization adds no migration record:
`export` and `recipient add` each record their own completion. An exchange that ends after `migration.authorized`
without consuming the authorization, at its own step 8 or with `wrong-state` at step 9, drops the authorization unused
and adds no migration record. An exchange refused before it issues a challenge, at step 5 or earlier, records no
migration event.

## Release checks

[§19](iron-vault-specification.md#19-v0-user-acceptance) requires export and destination-recipient
enrollment to "reject missing, incorrect, expired, replayed, or cancelled source-owner authorization, including when
the vault is already unlocked". Each case maps to a mechanism above:

| §19 case | How it is refused | Refusal |
|---|---|---|
| Missing: no authorization in the code | The operation takes a migration authorization by value, and only a method's proof constructs one | none: the code cannot be written |
| Missing: no answer at the prompt | The vault passphrase prompt gets no owner input: a client that never answers is cancelled at the prompt deadline, and one that sends a frame out of turn gets `unexpected-frame` (code 4) | `cancelled` |
| Incorrect: a wrong passphrase, or the approval passphrase in its place | The passphrase does not open `operational.age` | `wrong_passphrase` |
| Incorrect: another vault's envelopes | The unwrapped identity is not the one the service holds | `not_this_vault` |
| Expired | The challenge is taken, or the authorization consumed, after its expiry | `expired` |
| Replayed | The authorization is move-only and consumed by its operation; a used challenge is no longer in the slot | `not_pending` |
| Cancelled | No owner input at the prompt, or a `lock` there | `cancelled`, `locked` |
| The vault already unlocked | Being Ready constructs no authorization, and the method reads the envelopes from disk | `wrong_passphrase` unless the owner proves the passphrase now |
| Each method authorizes only its pending migration | The vault ID, operation and destination must be the consuming operation's own | `binding_mismatch` |
| A new export passphrase never authorizes on its own | It is asked for only after step 7 and is never checked as a source factor | none: the passphrase is never offered to a method |
| An earlier unlock never authorizes on its own | Nothing held in memory counts; every exchange runs the method again | none: the method always runs |

The epic's rejection suite names one test per row, except the type-level "Missing" row, which the compiler enforces.

## Open questions

The specification leaves each point below open. The design takes the default stated for each, until the owner
decides.

1. **Code without a caller.** `recipient add` calls the migration authorization modules; until `export` (EP-30) lands,
   its code paths (the `export` operation) have no caller outside tests.
2. **Expiry within one exchange.** *Decided: default accepted (2026-11-09).*
   [§16](iron-vault-specification.md#16-administration-recovery-and-migration) step 1 says that if the authorization
   expires before export begins, the check is repeated. *Default:* the exchange ends with `migration-denied`
   (`expired`), and running the command again repeats the check, with a new challenge. The alternative issues a new
   challenge and prompts again inside the same exchange, which would make it the one place with a second try.
3. **`recipient remove`.** *Decided: default accepted (2026-11-09).* §16 asks for "fresh existing-owner
   authorization" for `recipient remove` as well as `recipient add`, but removal is not a migration path. *Default:*
   removal is not a migration operation, and EP-28 chooses its check. If EP-28 uses this one, a third operation tag is
   the only change: the existing encodings stay as they are, so the persona does not change.
