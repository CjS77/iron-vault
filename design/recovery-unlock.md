# Recovery unlock

How `iron-vault unlock --recovery` opens the vault with the owner's offline recovery key when the vault passphrase is
forgotten, and sets a new vault passphrase in the same step, so the next start unlocks normally (specification
[§14](iron-vault-specification.md#14-recipients-startup-and-memory),
[§15](iron-vault-specification.md#15-service-states-and-errors),
[§16](iron-vault-specification.md#16-administration-recovery-and-migration)). §14 promises that "the recovery key opens
the vault without the unlock method's secret or device, so a forgotten passphrase ... never strands the vault"; this
command keeps that promise for the passphrase, with two exceptions under the default of [open question
7](#open-questions): when the recipient inventory is missing or damaged, or the vault already holds 64 recipients, no
rewrap can be built, and only `reset` is left, unless, for a missing or damaged inventory, the owner holds a backup of
it that still describes `identity.age`. Terms follow the [glossary](glossary.md). Recovering a lost approval
passphrase, and TPM or hardware-key recovery, are out of scope.

Passphrase unlock runs this chain ([storage-formats.md](storage-formats.md#passphrase-envelope)):

```text
vault passphrase ──scrypt──▶ operational.age ──▶ operational identity ──X25519──▶ identity.age ──▶ vault identity
recovery key ─────────────────────────────────────────────────────────X25519──▶ identity.age ──▶ vault identity
```

The recovery key is another recipient of `identity.age`, so it reaches the vault identity without the passphrase. What
it cannot do is open `operational.age`, so it cannot hand back the forgotten passphrase or reseal the old operational
identity. A recovery unlock therefore replaces the passphrase's path: it generates a new operational identity, enrolls
it in `identity.age` in place of the old one, and seals it into a new `operational.age` under the new vault
passphrase.

Four rules drive the design:

- **A crash never closes a way in.** At every point the recovery key opens the vault, and so does the old or the new
  vault passphrase. The new path is enrolled before the passphrase envelope is replaced, and the old one is retired
  only once the new envelope is on disk.
- **The recovery key gives what it already gives, and no more.** It opens the vault identity on its own, so setting
  the vault passphrase with it grants nothing new. It never gives approval: route policy, approvers and the other
  recipients stay as they are.
- **Re-running finishes the job.** Every state a failure leaves is a working vault, and the next recovery unlock
  retires every operational recipient but its own. No marker file is needed.
- **Nothing secret leaves the service.** The recovery key and the new passphrase are answers to the service's own
  secret prompts, never arguments or environment variables
  ([§5](iron-vault-specification.md#5-service-and-cli-separation-of-concerns)). Nothing logged or returned carries
  them, or the new operational identity's secret text.

Every point where the ticket or the specification leaves a choice is listed under [Open questions](#open-questions)
with its default and alternatives.

## Terms

- **Recovery unlock**: the admin command `iron-vault unlock --recovery` described here.
- **Recovery key attempt limit**: the count of recovery keys that could not be shown to open the vault at recovery
  unlock, with the passphrase attempt limit's constants ([Attempt limit](#attempt-limit)).

Both join the [glossary](glossary.md). "Forgotten passphrase" below means the vault passphrase `operational.age` is
sealed to when the recovery unlock starts; the service cannot tell forgotten from known, and treats it the same.

## CLI and protocol

`iron-vault unlock --recovery` takes no other argument. The CLI sends a command of its own, **command 24, `recovery
unlock`**, with no arguments, rather than a flag on `unlock` (command 4): its prompts, result and audit events differ
from `unlock`'s, and the admin server's `admin.command` record then names it `recovery_unlock`, so the log tells the two
apart from the first line. `unlock` keeps its wire format.

The exchange, after the request:

1. **Checks before any prompt**, in `unlock`'s order: the service is Locked (`wrong-state`), the vault is Initialized
   (`unlock-failed`, naming the [initialization state](vault-initialization.md#initialization-state)), a protected
   install's memory is locked (`memory-unprotected`), and the [recovery key attempt limit](#attempt-limit) is not
   cooling down (`unlock-rate-limited`). The vault passphrase attempt limit is not consulted.
2. **Recovery key.** A prompt, secret: `Recovery key`. `RecoveryKeySecret::parse` reads it as `recovery check` does;
   empty, non-UTF-8 or unparsable text ends the exchange with `recovery-key-invalid`, whose message holds nothing typed.
   There is no second try in the same exchange.
3. **Notice:** `Choose a new vault passphrase of at least 12 characters, different from every approval passphrase. Once
   the recovery unlock finishes, unlock refuses the forgotten vault passphrase.`
4. **New vault passphrase.** Two prompts, secret: `New vault passphrase` and `Repeat the new vault passphrase`. The
   [passphrase rules](vault-initialization.md#passphrase-rules) that need no file apply here: the two entries equal,
   compared in constant time; valid UTF-8; at least 12 Unicode scalar values. A broken rule ends the exchange with
   `passphrase-rejected`, naming the rule and nothing typed. The rule that it differs from every approval passphrase
   is checked at step 1 of the write order ([open question 6](#open-questions)).
5. **The recovery unlock** runs under the service-wide lock ([Write order](#write-order)). After the last prompt is
   answered nothing the CLI does stops it: a closed connection or a cancel lets it run to its end, as `init`'s step 5
   does. The key typed at step 2 is judged only here, after the new passphrase has been typed twice: judging it reads
   `identity.age` and runs the inventory check, which may write, so it needs the service-wide lock, and the service
   never holds that lock while it waits for the owner to answer a prompt.
6. **Checking.** The service moves to Checking with the vault identity it opened and runs the config check, as `unlock`
   does. Ready answers with the success result below; Unavailable answers `unlocked-unavailable`, naming the redacted
   reason. Either way the new passphrase is in force.

When stdin is not a terminal, each prompt's answer is its next line, as for every secret prompt. scrypt runs once for
each pinned software approver and once to seal the new passphrase envelope, up to about 17 seconds with 16 approvers
([Write order](#write-order)); that and the config check fit inside the CLI's 60-second timeout.

The success result:

| Tag | Field | Value |
|---|---|---|
| 2 | owner_lock_removed | flag, as `unlock`'s: `1` when the [owner-lock file](tpm-unlock.md#lock-across-restarts) is gone, `0` when its removal failed or could not be confirmed, so the next start may skip host unlock and go to Locked |
| 3 | vault ID | byte value, exactly 16 bytes: the ID in the manifest the recovery key opened |
| 4 | recorded | flag: `1` when the [recovery check record](recovery.md#the-recovery-check-record) was written, `0` when its write failed |

The CLI prints `the vault is unlocked with the recovery key and has a new vault passphrase: the service is Ready` and
exits `0`. For `owner_lock_removed` `0` it also warns on stderr, as `unlock` does, that the next start may skip host
unlock and go to Locked; for `recorded` `0`, that the key was proved but reminders still count from the last recorded
check. Errors go to stderr with exit code 1. Like every client command that carries a key, it disables core dumps first.

### Error codes

No code is new. These widen to cover command 24:

| Code | Name | For `recovery unlock` |
|---|---|---|
| `13` | `wrong-state` | the service is not Locked, at the request or at the re-check under the lock; the message says to run `iron-vault lock` first when it is Ready or Unavailable |
| `14` | `unlock-denied` | the key could not be shown to open this vault (`the recovery key could not be shown to open this vault`), which a wrong key causes and so can damage to the key's own stanza in `identity.age` or to `manifest.age`, as for a [recovery check](recovery.md#what-the-check-proves); or it opens the vault but is not enrolled as a `recovery` recipient (`the key opens this vault but is not one of its recovery keys`) |
| `15` | `unlock-failed` | the vault is not Initialized, a file could not be read or is malformed, the inventory check could not write, or a write step failed; the message names the file or step and, for a write step, which vault passphrase opens the vault now and to run `iron-vault unlock --recovery` again |
| `16` | `unlocked-unavailable` | every write finished, but the config check left the service Unavailable |
| `18` | `passphrase-rejected` | the new passphrase broke a rule, at its prompts or, for the rule that it differs from every approval passphrase, at step 1 |
| `27` | `memory-unprotected` | a protected install's memory is not locked |
| `30` | `recovery-key-invalid` | the text is not an `AGE-SECRET-KEY-1…` recovery key |
| `34` | `unlock-rate-limited` | the recovery key attempt limit is cooling down; the message says that too many keys in a row could not be shown to open this vault, naming no cause, and gives the whole seconds to wait |
| `38` | `recipient-set-invalid` | enrolling the new operational recipient would make more than 64 recipients |
| `39` | `recipient-inventory-damaged` | the inventory check found the recipient inventory missing or damaged; the message says that the key opens this vault, since step 1 opened it first, and names the damage |

No refusal changes any file, except that the inventory check may first finish or discard an interrupted recipient
change, as it does for every recipient command.

## States

Recovery unlock maps onto `AdminOperation::Unlock`, so the service state gate offers it exactly where `unlock` is
offered: Locked only. It runs on the same paths as `unlock`: the admin socket, an admin principal, an Initialized
vault, locked memory in a protected install. Its own state change is the one `unlock` makes, Locked to Checking, then
Ready or Unavailable.

**Ready and Unavailable refuse** with `wrong-state` before any prompt. An owner whose service is Ready, for example
after a host unlock, and who has forgotten the vault passphrase runs `iron-vault lock` and then `unlock --recovery`.
That costs a few seconds without serving. Allowing it in Ready would make it a passphrase change authorized by the
recovery key while the vault is open, a new authority path that gains the owner nothing over locking first, and v0 has
no passphrase change command ([open question 2](#open-questions)).

A recovery unlock never changes the service state on a refusal or a failed write: the service stays Locked.

## Write order

Everything below runs under the service-wide lock. The service waits for it, as `unlock` does: in Locked only a `lock`,
an `init`, a `reset`, a recovery check, a reminder evaluation or a config check takes it, each for seconds. It then
checks, under the service context's mutex, that the service is still Locked (`wrong-state`), the vault is still
Initialized (`unlock-failed`) and the recovery key attempt limit still allows a try (`unlock-rate-limited`), because
another `unlock`, a `reset` or a wrong key may have landed during the prompts.

| Step | Label | What the service does | Durable change | Ways in if a crash follows |
|---|---|---|---|---|
| 1 | `open` | Opens `identity.age` with the recovery key and verifies `manifest.age`'s MAC with what it unwraps, as a [recovery check](recovery.md#what-the-check-proves) does. Runs the [inventory check](recipients.md#the-inventory-check) with that identity, and requires the key's recipient key to be enrolled with role `recovery`. Loads the approval state with that identity and [compares the new passphrase](#the-approval-passphrase-comparison) with each software approver's approval passphrase; an approval state that cannot be loaded skips the comparison, and step 1 goes on. Generates the new operational identity, seals it to the new passphrase with `seal_passphrase_envelope`, and builds the step 2 set, which the [independence rule](recipients.md#independence-rule) must allow | none, unless the inventory check finishes or discards an interrupted change | recovery key, old passphrase |
| 2 | `enroll` | A [recipient change](recipients.md#the-recipient-change) that adds the new operational recipient (role `operational`, label `vault passphrase`, enrolled now) beside every current recipient, the old operational one included. The new envelope is proved, before it is written, to unwrap to the vault identity with the new operational identity and with the recovery key | `identity.age`, `recipients.age` | recovery key, old passphrase |
| 3 | `passphrase` | Writes `operational.age` with the sealed bytes by `write_passphrase_envelope`, then reads it back and requires the same bytes | `operational.age` | recovery key, new passphrase |
| 4 | `retire` | A recipient change that removes every `operational` recipient but the new one, proved as at step 2 | `identity.age`, `recipients.age` | recovery key, new passphrase |
| 5 | `finish` | Removes the owner-lock file with `durable_remove`; writes the recovery check record; clears both attempt counts; drops the recovery key and the new operational identity | the owner-lock file, `recovery.toml` | recovery key, new passphrase |

Then the service moves to Checking with the vault identity, as `unlock` does, and after it settles runs the recovery
reminder evaluation that follows every unlock.

**Why this order.** Each way in is a file pair: the old passphrase needs the old `operational.age` and its operational
recipient in `identity.age`; the new passphrase needs the new `operational.age` and the new recipient. Enrolling the new
recipient first makes `identity.age` accept both operational identities, so whichever `operational.age` is on disk at
step 3, whose replace is one atomic rename, its identity is enrolled. Retiring the old recipient last means it is dropped
only when the new envelope is read back from disk. Every rewrap keeps the recovery stanza, and is proved with the
recovery key before it is written, so the recovery key opens every `identity.age` the sequence can leave. Any other
order closes a way in: replacing `operational.age` first strands both passphrases until step 2 lands, and replacing the
operational recipient in one rewrap strands both until step 3 lands.

**What each step needs to go on.** A step runs only when the one before it finished:

- step 3 runs only once step 2's recipient change committed and finished: its inventory and cleanup steps too. A change
  that committed but left its staged inventory would be overwritten by step 4's, which would leave an inventory that
  matches no envelope and needs no repair;
- step 4 runs only once step 3's write returned no error, its directory fsync included, and its read back matched. A
  rename whose directory fsync failed may not survive a power loss, so the old recipient is kept;
- step 4's own change may fail after its commit point, at its inventory or cleanup step. The change stands, as it does
  for `recipient remove`, and the next inventory check finishes it, so the recovery unlock goes on to step 5.

**After a crash.** Each step is the existing recipient change or a durable replace, so a crash inside one leaves what
that primitive leaves: the next inventory check finishes or discards an interrupted recipient change from the staged
inventory, and `operational.age` is old or new, whole. Across steps:

| Last step durable | On disk | What opens the vault | What clears it |
|---|---|---|---|
| none, or 1 | as before | recovery key, old passphrase | nothing to clear |
| 2 | two `operational` recipients; `operational.age` old | recovery key, old passphrase. The new recipient's secret was in memory only, so it opens nothing | the next recovery unlock retires it |
| 3 | two `operational` recipients; `operational.age` new | recovery key, new passphrase. The old recipient opens only with an old copy of `operational.age` and the forgotten passphrase | the next recovery unlock retires it |
| 4 or 5 | one `operational` recipient; `operational.age` new | recovery key, new passphrase | nothing to clear; the owner-lock file may still be there, and a start that finds it goes to Locked |

An `operational` recipient left by an interrupted run shows in `recipient list`. `recipient remove` never removes an
`operational` recipient: it cannot tell which one `operational.age` holds without the passphrase. The next recovery unlock
retires it, because step 4 keeps only its own. A passphrase `unlock` reads neither the inventory nor the stanza count,
so it is unaffected.

**Failures.** A failed step ends the exchange with `unlock-failed`; the service stays Locked, and nothing later runs.
The message says which passphrase opens the vault now:

| Failed at | `vault_passphrase` | Message adds |
|---|---|---|
| step 1's inventory check write, or step 2 (any `committed`), or step 2's inventory or cleanup step | `old` | the vault passphrase is unchanged; run `iron-vault unlock --recovery` again |
| step 3 before the rename | `old` | as above |
| step 3's directory fsync or read back | `either` | the new passphrase was written but may not survive a power loss, and the old one is still enrolled; run `iron-vault unlock --recovery` again |
| step 4, `committed` `no` or `unknown` | `new` | the new passphrase is set and the forgotten passphrase's recipient may still be enrolled; run `iron-vault unlock` with the new passphrase, or `unlock --recovery` again to retire it |

A failed write at step 5 does not fail the recovery unlock: the owner-lock file's removal reports through
`owner_lock_removed`, the record's write through `recorded`.

The work under the lock is a few small reads, two X25519 unwraps, two MACs, the inventory check, one scrypt open for
each software approver, two wraps, one scrypt seal and about ten durable writes. At `PASSPHRASE_WORK_FACTOR` a scrypt
run takes half a second to a second, so a vault with the most approvers (16) spends up to about 17 seconds in scrypt,
inside the CLI's 60-second timeout.

### The approval passphrase comparison

`init` refuses a vault passphrase equal to the approval passphrase
([passphrase rules](vault-initialization.md#passphrase-rules)), and a recovery unlock keeps that rule for the vault
passphrase it sets. It holds no approval passphrase, so it compares the only way it can: step 1 tries the new
passphrase on each pinned `software` approver's [approver key envelope](storage-formats.md#approver-key-envelope)
with `open_signer_key`. The comparison runs only after the key has been judged: after the unwrap, the manifest's MAC,
the inventory check and the `recovery` role check. Someone without the key therefore always gets `unlock-denied` and
never `passphrase-rejected`. An envelope that opens ends the exchange with `passphrase-rejected` (`the vault and
approval passphrases must differ`) before the recovery unlock's own writes, so only the inventory check's repair may
have written. `KeyMismatch`, an envelope that opens to a key no approver pins, counts as a match too, because the
passphrase still opens an approval envelope. The opened signer key is dropped at once, and the message names no
approver. A wrong passphrase is the expected answer. An envelope that cannot be read or is malformed is not a match
either: the rule exists so the owner does not reuse a passphrase, and a damaged approver file is the approver
commands' to report, not a reason to strand the vault.

The same holds for the approval state itself. When step 1 cannot load it, because `approval.age` is missing or
damaged or the pair with the manifest is a [partial restore](storage-formats.md#state-generation), there is no pinned
approver list to compare with, and step 1 skips the comparison and goes on. This is the design's default: refusing
would strand a vault whose passphrase is lost, and storage-formats.md tells the owner of a partial restore to recover
with the recovery key. The damage stays on disk for the config check that follows, and the approver commands, to
report.

A `tpm` approver cannot be compared. Its approval PIN authorizes a key inside the TPM, there is no envelope to try it
on, and trying the new passphrase as a PIN would spend the TPM's wrong-PIN tries. The notice at step 3 asks the owner
to choose a passphrase different from every approval passphrase, which covers it.

The comparison gives nobody a guessing aid they lack. Every admin principal can read the state directory, the
`approver-<approver ID>.age` scrypt envelopes included, and can test guesses against them offline at the same scrypt
cost, and the approval passphrase prompts keep no attempt limit. A refusal says only that a passphrase the person
running the recovery unlock chose is an approval passphrase, and each answer costs a recovery unlock, which needs the
recovery key.

### Store API

The sequence lives in the store, beside the recipient change it is built from, as one function,
`replace_operational_identity`. It takes the state-directory lock, the vault identity, the inventory the check just
opened, the recovery identity, and the new operational identity with its sealed envelope; it runs steps 2 to 4 and
returns how many operational recipients it retired, or a typed error that names the failed step, its fault, the
recipient change's `committed` where there is one, and the `vault_passphrase` in force. It reuses:

- `rewrap_identity`'s body without its `RecipientChange`: the two changes here are built by two pure functions beside
  the independence rule, one that adds an `operational` entry and one that keeps only a given `operational` entry. The
  public `RecipientChange` still refuses both (`AddsOperational`, `RemovesOperational`), so no admin command can make
  them. The proof takes every identity the service holds, here the new operational identity and the recovery key;
- `write_passphrase_envelope` and `read_passphrase_envelope` for step 3;
- `check_recovery_key`'s unwrap and manifest check, split so step 1 keeps the unwrapped vault identity: a function that
  returns it with the vault ID, and `check_recovery_key` on top of it, which drops it.

## Attempt limit

A wrong recovery key does not count toward the [passphrase attempt
limit](migration-authorization.md#passphrase-attempt-limit), and that limit's cooldown does not refuse a recovery
unlock. The owner who reaches for the recovery key has usually just spent several wrong vault passphrases, so a
shared count would cool the recovery path down at the moment it is needed.

It has a count of its own, the **recovery key attempt limit**, with the same constants and rules: 5 consecutive
failures, then a cooldown of 30 seconds that doubles with each further failure up to 15 minutes; held in memory in the
service context; kept by `lock`; cleared by a success and by a restart. It is checked before the `Recovery key` prompt
and again under the context's mutex before the unwrap. A refusal ends the exchange with `unlock-rate-limited`, whose
message gives the seconds left, rounded up, and is recorded as `vault.recovery-unlock-refused` with `rate_limited` and
`retry_after`.

The key carries 256 bits, so the limit adds no strength against guessing. What it does is refuse fast retries and make
each one a WARN record. Only a key that is judged and could not be shown to open this vault counts: `not_a_recipient`
and `identity_unverified`. Damage to the key's own stanza in `identity.age`, or to `manifest.age`, gives the same two
answers for the right key, and nothing the service reads tells them from a wrong key, so they count too: exempting them
would exempt every wrong key. That costs an owner with a damaged vault a cooldown of at most 15 minutes, cleared by a
restart, during which `recovery check`, which keeps no limit, can test the other keys. Damage the service can tell apart
does not count: a file it could not use (`unavailable`) leaves the key unjudged, and a damaged inventory
(`inventory_damaged`) is found only after the key opened the vault. Unparsable text is a typo the Bech32 checksum
caught, not a guess at a key, and a key that opens the vault but is not a `recovery` recipient is not a guess either;
neither counts. `recovery check` keeps no limit ([recovery.md](recovery.md#what-the-check-proves)), and this design does
not add one there ([open question 3](#open-questions)).

A successful recovery unlock clears both counts at step 5: the recovery key's, because the key was proved, and the
vault passphrase's, because the passphrase those failures guessed at is retired.

## Approval

Recovery unlock needs no approval passphrase, no approval signer and no migration authorization:

- **It changes no route policy and no approver.** The approved config, its signature, the approval state and every
  approver key envelope stay byte-identical, so nothing a recovery unlock does needs owner presence
  ([§12](iron-vault-specification.md#12-configuration-approval-and-reload)). After it, `config approve`, `replace`,
  `rm`, `recipient remove` and the approver commands still need an approval signer.
- **The operational identity is not an approver.** It opens the vault; it signs nothing. Replacing it is the same kind of
  change as `init` writing it.
- **It changes no other recipient.** Only `operational` entries are added or retired. No key the owner did not hold
  before is enrolled, so it is not the alternate migration path of
  [§16](iron-vault-specification.md#16-administration-recovery-and-migration), which needs migration authorization.

**Migration in two steps.** The vault passphrase is a [source-owner
method](migration-authorization.md#source-owner-method), and a recovery unlock sets it. So the recovery key, which
does not authorize a migration itself, leads to one in two steps: a recovery unlock, then `export` or `recipient add`
authorized with the passphrase it set. That relaxes the written rule that the recovery key is not a migration factor
([migration-authorization.md](migration-authorization.md#source-owner-method)). It grants nothing new, because the key
already opens the vault identity, and with it every credential, on its own; whether the rule should still hold is
[open question 10](#open-questions).

**A stolen recovery key.** Whoever holds the recovery key can already open the vault identity: with a copy of
`identity.age` and the record files they decrypt every credential offline. Only an admin principal can run a recovery
unlock, and every admin principal can read the state directory: root in the Protected and Container profiles, the
service's own account in Development ([§5](iron-vault-specification.md#5-service-and-cli-separation-of-concerns)). So
the recovery key and an admin principal together already reach every credential, and a recovery unlock gives them
nothing more than that. What it does give them, a vault passphrase of their choosing, authorizes `export` and
`recipient add`, and through them the same credentials they could already decrypt. The approval signer still stands
between them and route policy: a recovery unlock changes no approver, and the [comparison with the approval
passphrases](#the-approval-passphrase-comparison) tells them nothing they could not test offline against the approver
key envelopes.

The owner learns of a recovery unlock they did not run from `vault.recovery-unlock` in the audit log and from the
passphrase that stopped working. The remedy is the one for any stolen recovery key: rotate it with `recipient add
--recovery` and `recipient remove`, and rotate the credentials at their providers.

## Recovery check

A successful recovery unlock records a recovery check. Step 1 proves exactly what a recovery check proves: the key
unwraps the current `identity.age`, and the identity it unwraps verifies the manifest's MAC. Step 5 therefore writes
the [recovery check record](recovery.md#the-recovery-check-record) as a successful recovery check does, with
`last_checked` the step 1 time and `since` kept, and clears the in-memory reminder spacing. A failed write does not fail
the recovery unlock; the result carries `recorded` `0` and the CLI warns. A refused or failed recovery unlock leaves
the record alone. This makes it the record's third writer, beside a successful recovery check and a reminder
evaluation that finds no record.

## Audit

These join the [catalogue](audit-logging.md#catalogue). None carries the recovery key's text, either passphrase, or any
operational identity's secret text; a recipient key is public.

| Event | Level | When | Fields |
|---|---|---|---|
| `vault.recovery-unlock` | INFO | step 5 finished: the new passphrase is in force | `vault_id`, `recipient` (the new operational recipient key), `retired` (operational recipients retired), `recorded`, with `error_kind` when the record was not written |
| `vault.recovery-unlock-refused` | WARN | the recovery unlock was refused before step 2 | `refusal`; `retry_after` for `rate_limited`; `file` and `error_kind` for `unavailable`; `inventory_damage` for `inventory_damaged` |
| `vault.recovery-unlock-failed` | WARN | a step from 2 to 4, or step 1's inventory check write, failed | `step` (`open`, `enroll`, `passphrase` or `retire`), `error_kind`, `committed` for `enroll` and `retire`, `vault_passphrase` (`old`, `either` or `new`) |

`refusal` is one of `rate_limited`, `invalid_key`, `passphrase_rejected`, `not_a_recipient`, `identity_unverified`,
`not_recovery_role`, `unavailable` (a file could not be read or is malformed), `inventory_damaged` and `set_invalid`.

The checks a recovery unlock shares with `unlock`, for state, initialization and memory, write `vault.unlock-refused`
as they do for `unlock`; `admin.command`, written first with `command` `recovery_unlock`, says which command it was.
Steps 2 and 4 are recipient changes, so a committed one writes `recipient.added` (role `operational`) or
`recipient.removed` for each retired recipient, as every recipient change does; a failed one is reported in
`vault.recovery-unlock-failed`, not again in `recipient.change-failed`. The inventory check writes
`recipient.inventory-damaged` and `recipient.change-recovered` as usual. The state changes that follow step 5 are
`service.lock-transition` records, as for `unlock`.

## Interactions

- **`unlock`** is unchanged. After a recovery unlock it opens the vault with the new passphrase and refuses the
  forgotten one as `wrong passphrase`.
- **Migration authorization**'s vault passphrase method reads `operational.age` and `identity.age` fresh, so the new
  passphrase authorizes `export` and `recipient add` at once.
- **The owner-lock file** is removed at step 5, as passphrase `unlock` removes it
  ([tpm-unlock.md](tpm-unlock.md#lock-across-restarts)): the owner is present.
- **Host unlock** is unaffected: the `host-unlock` recipient is kept, and part 1 of the independence rule is not
  touched, because only `operational` entries change.
- **`recovery check`** passes with the same key after a recovery unlock: the recovery stanza is rewrapped, not removed.
- **`reset`** is the last way out, once no recovery key, vault passphrase or backup opens the vault. A refusal does not
  show that a key is wrong, since damage gives `unlock-denied` too, and `reset` cannot be undone, so the manual has the
  owner keep the files, try every key with `recovery check` and restore from a backup first ([recovery key
  recipe](../book/src/cookbook/recovery-key.md#if-unlock---recovery-fails)).
- **Old copies.** A recovery unlock never changes the vault identity, and every record and the manifest stay sealed
  to its public key. So the forgotten passphrase, with a copy of `operational.age` and `identity.age` taken before
  the recovery unlock, still yields the vault identity, and that identity decrypts every current record, as a removed
  recipient still opens old copies ([§16](iron-vault-specification.md#16-administration-recovery-and-migration)).
  What a recovery unlock promises is only that the forgotten passphrase no longer opens the live `operational.age`.
  It is no remedy for a leaked passphrase; rotating the credentials at their providers is. Retiring the old
  operational recipient at step 4 is hygiene, not a security boundary, which is why the extra recipient a crash after
  step 3 leaves behind is harmless.

## Release checks

The implementation tickets add these tests, named here so the acceptance index can cite them:

| Promise | Specification |
|---|---|
| A recovery unlock opens a Locked vault into Ready; after a restart the new passphrase unlocks and the forgotten one is refused | [§14](iron-vault-specification.md#14-recipients-startup-and-memory), [§16](iron-vault-specification.md#16-administration-recovery-and-migration) |
| A failure injected at each write step leaves a vault that the recovery key and the old or the new passphrase, as the failure table says, open; a second recovery unlock then leaves exactly one `operational` recipient | [§13](iron-vault-specification.md#13-vault-structure-and-durable-writes), [§14](iron-vault-specification.md#14-recipients-startup-and-memory) |
| A recovery unlock's write steps, up to the move to Checking, leave every credential record, the manifest, the approval state and every approver key envelope byte-identical | [§13](iron-vault-specification.md#13-vault-structure-and-durable-writes), [§12](iron-vault-specification.md#12-configuration-approval-and-reload) |
| Ready and Unavailable refuse it with `wrong-state` before any prompt | [§15](iron-vault-specification.md#15-service-states-and-errors) |
| A wrong recovery key neither adds to nor is refused by the vault passphrase attempt limit, and the sixth wrong key in a row is refused before its prompt | [§16](iron-vault-specification.md#16-administration-recovery-and-migration) |
| No recovery key, passphrase or secret-key text reaches the log or the result | [§18](iron-vault-specification.md#18-logging) |

## Open questions

The design takes the default stated for each until the owner decides.

1. **A command of its own.** *Default:* command 24, `recovery unlock`, sent by `unlock --recovery`, so the prompts, the
   result and the log differ cleanly from `unlock`'s. The alternative is an argument on command 4, which keeps one
   command ID and makes `unlock`'s handler branch on it.
2. **Ready.** *Default:* refused; the owner runs `lock` first. The alternative allows it in Ready as a passphrase reset
   from an open vault, authorized by the recovery key, with no outage.
3. **The attempt limit.** *Default:* a recovery key attempt limit of its own, with the passphrase limit's constants,
   for recovery unlock only. The alternatives count wrong recovery keys in the vault passphrase limit, which cools the
   recovery path down after the passphrase guesses that usually precede it; share one recovery key count with
   `recovery check`, which reverses that design's decided "no attempt limit"; or keep no limit, since the key carries
   256 bits.
4. **Recording a recovery check.** *Default:* a successful recovery unlock writes the recovery check record, because it
   proved the same thing. The alternative leaves the record to `recovery check` alone.
5. **Which keys may run it.** *Default:* only a key enrolled with role `recovery`; an `added` or `host-unlock` key that
   opens the vault is refused with `unlock-denied`, so the recovery check record is never written for a key that is not
   a recovery key. The alternative accepts any recipient that opens the vault, as `recovery check` does.
6. **The new passphrase against the approval passphrases.** *Default:* compared, as `init` compares: step 1 tries the
   new passphrase on each software approver's key envelope and refuses one that opens with `passphrase-rejected`
   ([The approval passphrase comparison](#the-approval-passphrase-comparison)). A `tpm` approver's PIN cannot be
   compared, so the notice covers it, and an approval state that cannot be loaded skips the comparison rather than
   strand the vault. The comparison is no guessing aid: an admin principal can already test guesses
   offline against the `approver-<approver ID>.age` envelopes, and the approval passphrase prompts have no attempt
   limit. Its cost is one scrypt run per software approver, up to 16, under the service-wide lock. The alternative
   leaves the passphrase uncompared and relies on the notice, which saves those seconds and lets the owner reuse an
   approval passphrase as the vault passphrase, against the rule `init` enforces.
7. **No way to rewrap.** *Default:* a missing or damaged recipient inventory, or a vault already at 64 recipients, is
   refused before any write, and the service stays Locked; with the passphrase lost the owner's only way out is `reset`,
   unless they hold a backup of the inventory that still describes `identity.age`. The recipient inventory is the only
   record of the other recipients' keys, so without it no rewrap can keep them. This conflicts with
   [§14](iron-vault-specification.md#14-recipients-startup-and-memory)'s promise that a forgotten passphrase never
   strands the vault, and the way out [recipients.md](recipients.md#the-inventory-check) gives for a damaged inventory,
   `export` and `import`, needs the forgotten passphrase. The alternatives:
   - after a confirmation typed at a terminal, as `reset` asks, rewrap `identity.age` to exactly two recipients, the
     new operational recipient and the recovery key just typed, and write a fresh inventory naming those two. Every
     other recipient, `host-unlock` and `added` ones included, is dropped and must be enrolled again; this keeps the
     §14 promise in both cases;
   - open the vault for serving without changing the passphrase, until the next restart, which keeps the promise only
     until then.
8. **A failure at step 4.** *Default:* `unlock-failed`, and the service stays Locked, though the new passphrase already
   opens the vault, so the command succeeds only when everything it set out to do is done. The alternative moves to
   Checking anyway and reports the old recipient still enrolled in the result.
9. **Error codes.** *Default:* no new code; `unlock-denied`, `unlock-failed` and `unlock-rate-limited` widen to command
   24, with messages that say what happened. The alternative adds `recovery-unlock-denied` and a code for a failed write
   step, so a script can tell a partly done recovery unlock from an unreadable file.
10. **Migration in two steps.** *Default:* allowed. The passphrase a recovery unlock sets authorizes `export` and
    `recipient add` like any vault passphrase, so the recovery key leads to a migration in two steps
    ([Approval](#approval)), and [migration-authorization.md](migration-authorization.md#source-owner-method) and the
    [§16](iron-vault-specification.md#16-administration-recovery-and-migration) change say so. It grants nothing new,
    because the key already opens the vault identity. The alternative keeps the rule that the recovery key never leads
    to a migration: step 5 records durably that the vault passphrase came from a recovery unlock, and migration
    authorization refuses that passphrase until the owner has once proved an approval signer. That needs a new
    state-directory file and a new step, and protects nothing the key does not already reach offline.
