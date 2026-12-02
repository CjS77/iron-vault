# Admin protocol

The CLI and the service talk only over the admin socket (spec [§5](iron-vault-specification.md#5-service-and-cli-separation-of-concerns)). This document specifies the bytes they exchange:
the **admin protocol**. Terms are defined in the [glossary](glossary.md). The codec is `iron_vault::admin::protocol`;
it is pure and does no I/O. The [admin socket](#admin-socket) section specifies the service's transport:
binding, the peer check and the server loop (`iron_vault::admin::socket` and `iron_vault::admin::server`).

Three properties drive the design:

- **Versioned and deterministic.** Every value has exactly one encoding, so decoding and re-encoding an accepted frame
  reproduces its bytes, and a peer can never be talked into reading one frame two ways.
- **Hostile input is an error, never a crash.** A peer can only make the decoder return a typed error. Nothing it
  sends makes the decoder allocate more than the body bound.
- **Owner input stays out of general-purpose code.** It has its own frame kind, is never parsed as fields, and never
  passes through `serde`, logs or error messages.

## Exchange

One connection carries one exchange:

1. The CLI sends one **admin request**: a command and its arguments.
2. The service sends zero or more **prompts**, **notices** and **reveals**, in any order. The CLI answers each prompt
   with exactly one **owner input** frame before the service sends anything else, or, only when the prompt is
   switchable, with one **switch** frame. A notice or a reveal is shown to the
   owner and never answered.
3. For `export`, after its prompts, the service sends the migration bundle as **bundle data frames**, the last of them
   empty. For `import`, the CLI sends them right after its request. Neither side
   answers a bundle data frame ([Bundle data](#bundle-data-kind-9)).
4. The service sends exactly one **admin response**, success or error, and closes the connection.

The service, not the CLI, decides what to prompt for: the service owns the operation ([§5](iron-vault-specification.md#5-service-and-cli-separation-of-concerns)), so a modified CLI cannot
skip a step by not asking for it. A frame of a kind the receiver does not expect at that point in the exchange ends
it: the service answers with an `unexpected-frame` error response and closes; the CLI reports the fault and closes.

```mermaid
sequenceDiagram
    participant CLI
    participant Service
    CLI->>Service: admin request
    loop zero or more times
        alt prompt
            Service->>CLI: prompt (label, secret?, switchable?)
            CLI->>Service: owner input, or switch when switchable
        else notice
            Service->>CLI: notice (text)
        else reveal
            Service->>CLI: reveal (secret value)
        else bundle data (export, last one empty)
            Service->>CLI: bundle data frame
        end
    end
    Service->>CLI: admin response (success or error)
    Note over Service: closes the connection
```

## Frame

Every frame is a 7-byte header followed by its body. Integers are big-endian.

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 2 | protocol version | `u16`, `2` |
| 2 | 1 | frame kind | `u8`, see below |
| 3 | 4 | body length | `u32`, at most 65 536 |
| 7 | body length | body | depends on the frame kind |

| Kind | Frame | Sent by | Body |
|---|---|---|---|
| `1` | admin request | CLI | fields |
| `2` | prompt | service | fields |
| `3` | owner input | CLI | the value itself |
| `4` | admin response: success | service | no fields (empty) |
| `5` | admin response: error | service | fields |
| `6` | notice | service | fields |
| `7` | reveal | service | the value itself |
| `8` | switch | CLI | empty |
| `9` | bundle data | service for `export`, CLI for `import` | the bytes themselves |

The body bound is 64 KiB (65 536 bytes). It is far above any label, message or typed value an operation needs, and
small enough that a hostile length costs nothing. A body length above the bound is refused as soon as the header is
read, before any body byte is read or any buffer is sized from it.

The decoder checks the header in this order: version, then kind, then length, so a peer speaking a newer version is
always told so, even when its frame kinds are unknown here. A peer may send fewer bytes than a frame needs; the decoder
then asks for more (`NeedMore(n)`: at least `n` more bytes before it can make progress) and the transport reads on.
Bytes after a complete frame belong to the next frame.

## Body encoding

Every body except owner input, a reveal, a switch and bundle data is a sequence of **fields**:

| Size | Field part |
|---|---|
| 2 | tag, `u16` |
| 4 | value length, `u32` |
| value length | value |

- Tags are **strictly ascending**. A repeated tag, or a tag lower than the one before it, is an error, so field order
  cannot vary and no field can appear twice.
- Every field a frame kind defines is required, and no other tag is allowed: a missing field and an unknown tag are
  both errors. A later version adds optional fields, if it needs them, by bumping the protocol version.
- A field must fit inside the body; a field header or value that runs past the end of the body is an error.
- Integer values have a fixed width; any other length is an error.
- Text values are UTF-8, checked on decode.
- A flag is one byte, `0` (false) or `1` (true); any other byte is an error.
- A byte value is taken as is. The codec checks only its length, against the limit its field defines, and never
  interprets, normalizes or re-encodes it, so the bytes decoded are the bytes sent.

### Admin request (kind 1)

| Tag | Field | Value |
|---|---|---|
| 1 | command | `u16` command ID |

A command's arguments, when it has any, follow at tags 2 and up, defined with the command. An unknown command ID is
an error.

| Command ID | Command | Arguments | Result |
|---|---|---|---|
| `1` | `ping` | none | the deployment profile |
| `2` | `config approve` | the proposed config bytes | the committed version, the config digest and the summary headline |
| `3` | `caller-token` | none | a fresh [caller token](#caller-token), once |
| `4` | `unlock` | none | whether the [owner-lock file](tpm-unlock.md#lock-across-restarts) is gone |
| `5` | `lock` | none | whether the vault identity and cached secrets were confirmed cleared, and whether the owner-lock file was written |
| `6` | `status` | none | the [status report](#status) |
| `7` | `init` | the [host unlock flag](#init) | the vault ID, the committed version and the recipient roles enrolled |
| `8` | `add` | the credential name, kind and permitted origins, or for an OAuth client the provider definition | the [record ID](#add) |
| `9` | `list` | none | the [credential list](#list) |
| `10` | `replace` | the credential name, kind and permitted origins, as `add` | the new [record ID](#replace) |
| `11` | `rm` | the credential name | none |
| `12` | `recovery check` | none | the vault ID, the check time and whether the [check was recorded](#recovery-check) |
| `13` | `recipient list` | none | the enrolled recipients, in inventory order ([recipients.md](recipients.md#admin-protocol)) |
| `14` | `recipient add` | the recipient key text and label ([recipients.md](recipients.md#admin-protocol)) | the key and the recipient count after the change |
| `15` | `recipient remove` | the recipient key | the recipient count after the removal ([recipients.md](recipients.md#admin-protocol)) |
| `16` | `approver list` | none | the pinned approvers, in approver order, each marked active or not ([approval-signers.md](approval-signers.md#admin-protocol)) |
| `17` | `approver add` | the signer kind and the label ([approval-signers.md](approval-signers.md#admin-protocol)) | the new approver ID and the approver count |
| `18` | `approver remove` | the approver ID, 16 bytes ([approval-signers.md](approval-signers.md#admin-protocol)) | the approver count after the removal |
| `19` | `export` | none | the [vault ID, the record count and the bundle's byte count](#export) |
| `20` | `import` | the [host unlock flag](#import), as `init`'s | the [vault ID, the record count, the committed and highest reserved versions, the config digest and the recipient roles](#import) |
| `21` | `reset` | none | the [vault ID, the files removed, the foreign files left and whether the vault identity was cleared](#reset) |
| `22` | `forget-machine` | the retired machine's recipient key text, tag 2 | whether the [independence rule holds and the recovery check state](#forget-machine) |
| `23` | `login` | the account record's name, the client record's name, the scopes, the permitted origins and the account ([login](#login)) | the [verified account, the granted scopes and the outcome](#login) |
| `24` | `recovery unlock` | none | whether the owner-lock file is gone, the vault ID and whether a [recovery check was recorded](#recovery-unlock) |

**No command accepts an external signature** ([§5](iron-vault-specification.md#5-service-and-cli-separation-of-concerns)). The service signs only the pending config of its own approval
transaction, and no command takes a signature, an approval envelope or a signing key as an argument, or as owner
input. Normal loading verifies only the `config.toml.sig` the service itself published. A later command that would
take any of these is out of bounds for this protocol, whatever it is for.

`ping` changes nothing; the service answers it with a success response naming its deployment profile. The response's
frame header already carries the service's protocol version, so the result does not repeat it. `ping` lets the CLI
check that the service is up and which profile it runs before the real commands exist.

#### lock

Clears the vault identity and cached secrets from the service's memory (spec [§16](iron-vault-specification.md#16-administration-recovery-and-migration), [§14](iron-vault-specification.md#14-recipients-startup-and-memory)) and moves the service
from Ready or Unavailable to Locked. It takes no arguments and no prompt. In order, the service stops admitting requests, withdraws the
serving snapshot so requests running on it stop where the transport permits ([§12](iron-vault-specification.md#12-configuration-approval-and-reload)), and drops the approval state. It
then waits for the last holder of the old snapshot, a request or a streaming response body, to release it (the *lock
drain*, at most 10 seconds). The vault, which the snapshot owns, is dropped when that last holder releases it, so during
the drain the vault may still be in memory. Unavailable has no snapshot to withdraw: there the service drops the vault
identity it kept for a repair, which clears it at once unless a request still holds a vault from before the failed check.
Before any of this, `lock` cancels the command that holds the service-wide lock if it is waiting at a prompt, then waits
for that lock ([config-approval.md](config-approval.md#the-service-wide-lock)). The cancelled command answers with an
error; a `config approve`, for example, answers `approval-unavailable`.

Once the state check allows the lock, and under the service-wide lock, the service writes the
[owner-lock file](tpm-unlock.md#lock-across-restarts) `locked-by-owner` with `durable_replace`, before it withdraws
the serving snapshot, so a crash at any later point still leaves it and no restart undoes the lock by host unlock. It
does so in every profile. A failed write does not stop the lock: the service still locks and clears the vault, logs the
failure at WARN with the error kind only, and says so in the result.

The success result:

| Tag | Field | Value |
|---|---|---|
| 2 | cleared | flag: `1` when every snapshot was released within the drain and the vault identity was cleared, `0` when a request still held a snapshot or the identity |
| 3 | persisted | flag: `1` when the owner-lock file was written, `0` when the write failed or could not be confirmed, so the lock may not survive a restart |

`cleared` `0` is a success, not an error: the service is Locked and admits nothing, but a request that ignored its
cancellation still holds secrets until it ends, and the service logs how many. `persisted` `0` is a success too. The
CLI prints `locked` for any result, then on stderr a warning for `cleared` `0` that secrets may remain in memory, and a
warning for `persisted` `0` that a restart or reboot may open the vault unattended if host unlock is set up; all exit
with code `0`. Only a Ready or Unavailable service locks: in any other state the command fails with `wrong-state`, and a
Locked service has nothing to lock and writes nothing.

#### config approve

Runs the approval transaction (spec [§12](iron-vault-specification.md#12-configuration-approval-and-reload); [config-approval.md](config-approval.md#the-transaction)) on the bytes the
owner proposes.

| Tag | Field | Value |
|---|---|---|
| 2 | config | byte value: the exact proposed config, at most `MAX_CONFIG_LEN` (61,440) bytes |

The decoder refuses a longer config as `malformed-frame`, so a request body is never above 61,454 bytes, inside the
frame bound. The bytes are a byte value, not text: the service's config parser reports a non-UTF-8 config as an
invalid config, with its own message, and the digest covers the bytes exactly as sent.

The exchange, after the request:

1. The service writes the pending config and validates it. An invalid config ends the exchange with `config-invalid`
   before any prompt.
2. **Summary.** The service sends the approval summary as one or more notices: the header (vault ID, the version this
   approval will commit, the config digest, the committed version), then the sections in their fixed order. A summary
   longer than one notice continues in the next, and nothing is ever truncated (see [Notice](#notice-kind-6)).
3. **Confirmation.** A prompt, not secret: `Approve this config as version <n>? Type yes to approve`. Any answer other
   than exactly `yes` ends the exchange with `declined`. No version is reserved.
4. **Approval passphrase.** A prompt, secret, naming the asked approver by its label, escaped:
   `Approval passphrase for "<label>"`. The service opens the approver key with it. A
   wrong passphrase ends the exchange with `approval-denied`, still before any reservation. There is no second try in
   the same exchange. Summary, confirmation, then passphrase is the order of [§12](iron-vault-specification.md#12-configuration-approval-and-reload)'s sequence diagram, which its text
   words differently ([open question 6](config-approval.md#open-questions)).
5. The service runs steps 2 to 6 of the transaction, including the config check after the commit, and answers once
   the check has ended, with the result or an error below. A success means the new config is active.

A prompt that gets no owner input cancels the command, as for every command, before a version is reserved. The service
answers within the CLI's 60-second timeout after the passphrase: scrypt, three durable replaces, two renames, a
directory fsync and a signature check take a few seconds.

The success result:

| Tag | Field | Value |
|---|---|---|
| 2 | committed version | `u64` |
| 3 | config digest | byte value, exactly 32 bytes: BLAKE2b-256 of the approved config |
| 4 | summary headline | UTF-8 text: one line of counts per summary section |

The full summary was already shown as notices before the confirmation, and goes to the audit log. The result carries
only the headline, which is bounded whatever the config's size, so the response always fits in one frame. The CLI
prints `approved version <n> (blake2b:<64 hex>)` and the headline to stdout.

Errors specific to `config approve`:

| Code | When | Version consumed |
|---|---|---|
| `busy` | another approval, vault write or reload holds the service-wide lock | no |
| `config-invalid` | the proposed config fails parsing, validation or activation; the message names the rule and the configured names involved, escaped, and never quotes other config bytes | no |
| `declined` | the owner did not answer the confirmation with `yes` | no |
| `approval-denied` | the approval passphrase did not open the approver key, the key it opened is not the asked approver's, or the TPM refused a TPM approver's PIN | no |
| `tpm-locked-out` | the TPM is in lockout, or the reserve withheld the try, at step 2; the message gives the seconds to wait | no |
| `approval-unavailable` | the service cannot approve now: its state does not allow it (only Ready and Unavailable with an invalid policy do), the approval state is damaged, the version counter is exhausted, a write failed before any version was reserved, no pinned approver can be asked on this install, the TPM signing helper refused a TPM approver for a reason other than its PIN or a lockout (the message names its status), or a `lock` cancelled the approval at a prompt; the message says which. Also when a task running part of the approval, other than the blocking task of its commit and publish, ended without a result (it panicked, or the runtime was shutting down). The message then says that nothing was reserved, if the task was running step 1, or that a version may be consumed or committed | no, except after a crash past step 1: possibly |
| `approval-failed` | the transaction failed after its reservation and before its commit; the active policy is unchanged | yes; the message names it |
| `committed-not-active` | the commit landed, or may have landed, but it could not be settled, published or activated, or the blocking task of the commit and publish ended without a result; the service is Unavailable, and a reload does not leave that state: only an authorized repair (`Repaired`, then Checking) or a restart does | yes; the message names the version |

#### unlock

Opens the vault with the interactive passphrase (spec
[§14](iron-vault-specification.md#14-recipients-startup-and-memory),
[§15](iron-vault-specification.md#15-service-states-and-errors),
[§16](iron-vault-specification.md#16-administration-recovery-and-migration)). It is allowed only while the service
is Locked; in any other state the exchange ends with `wrong-state` before any prompt, and the state is unchanged. It
also needs an initialized vault: unless the [initialization state](vault-initialization.md#initialization-state) is
Initialized, the exchange ends with `unlock-failed` before any prompt, and the message names the initialization state
and says to run `iron-vault init`. For Unfinished it adds that an init or an import may be in progress, and for Unrecognized it
names the first offending files instead. Files beside a manifest never refuse `unlock`: it logs their names at WARN.
In a protected install whose memory is not locked, the exchange ends with `memory-unprotected` before any prompt, and
the message names the `RLIMIT_MEMLOCK` soft limit or the locking error
([§14](iron-vault-specification.md#14-recipients-startup-and-memory)); the service stays Locked. The checks run
in this order: state, initialization state, memory. A vault that is not Initialized has no secret to protect, and
`iron-vault init` is the step the owner needs first, so its `unlock-failed` comes before `memory-unprotected`.
The state is read again under the service context's mutex in step 2.

After those checks and before the prompt, the service checks the
[vault passphrase attempt limit](migration-authorization.md#passphrase-attempt-limit), which `unlock` shares with
migration authorization. While it cools down, the exchange ends with `unlock-rate-limited` before any prompt, and the
message gives the seconds left, rounded up. The service stays Locked, and the refusal is recorded as
`vault.unlock-refused` with `rate_limited` and `retry_after`.

1. **Vault passphrase.** A prompt, secret: `Vault passphrase`. The value is the vault-unlock passphrase, never the
   approval passphrase: the two are separate types, and unlocking never implies authority to approve. Empty or
   non-UTF-8 input cannot be the passphrase and is answered as a wrong one.
2. The service waits for the service-wide lock, as a reload does: in Locked only a `lock`, an `init` or a config check
   holds it, each for seconds, so the passphrase already typed is not refused as `busy`. It then checks the state
   again under the service context's mutex, so two unlocks never both open the vault, checks the attempt limit again
   (`unlock-rate-limited`), so two exchanges that passed the check before the prompt cannot both test a passphrase,
   and opens `operational.age` with the passphrase, then `identity.age` with the operational identity, which is
   dropped as soon as the vault identity is unwrapped ([§13](iron-vault-specification.md#13-vault-structure-and-durable-writes)). A wrong passphrase ends the exchange with
   `unlock-denied`, whose message is only `wrong passphrase`; an envelope that cannot be read or opened ends it with
   `unlock-failed`. Either way the service stays Locked, and no other storage is tried (§15). A wrong passphrase adds
   to the attempt count and an opened vault clears it; an envelope that cannot be read adds nothing. There is no second try
   in the same exchange.
3. Once the vault identity has unwrapped, and before the answer, the service durably removes the
   [owner-lock file](tpm-unlock.md#lock-across-restarts), which an earlier `lock`, or a `reset` that stopped before its
   commit point, may have left, so the next start can host-unlock again. A failed removal does not fail the unlock; it
   is logged at WARN with the error kind only.
4. The service moves to Checking and runs the config check. Ready answers with a success whose result is the flag below.
   Unavailable answers `unlocked-unavailable`, and the message names the redacted reason (`policy invalid` or
   `recovery needed`), never the check's detail, which goes to the log at WARN; when removing the owner-lock file
   failed or could not be confirmed, the message ends by saying that the next start may skip host unlock and go to
   Locked.

The success result:

| Tag | Field | Value |
|---|---|---|
| 2 | owner_lock_removed | flag: `1` when the owner-lock file is gone (removed, or never there), `0` when the removal failed or could not be confirmed, so the next start may skip host unlock and go to Locked |

The CLI prints `the vault is unlocked: the service is Ready`, and for `0` also a warning on stderr that the next start
may skip host unlock and go to Locked; both exit with code `0`.

Each state change is recorded at INFO as the audit event `service.lock-transition` under the target `iron-vault.audit`,
with `from_state` and `to_state` and nothing the owner typed ([audit events](audit-logging.md#audit-events)). scrypt and the config check take a few seconds, inside the CLI's 60-second timeout.

#### add

Enrols a new credential (spec [§16](iron-vault-specification.md#16-administration-recovery-and-migration), [§6](iron-vault-specification.md#6-credential-records-and-configuration)). The name, kind and permitted origins are arguments, because none of
them is secret; the material is owner input, so it never travels as an argument ([§5](iron-vault-specification.md#5-service-and-cli-separation-of-concerns)) and stdin carries
nothing else: `pass show fx | iron-vault add fx --origin api.fx.example` works.

| Tag | Field | Value |
|---|---|---|
| 2 | name | UTF-8 text: the credential name |
| 3 | kind | `u8`: `1` static, `2` basic, `3` oauth_client |
| 4 | origins | byte value: the requested origins below; empty for kind `3` |
| 5 | provider definition | kind `3`: the [provider definition](oauth.md#provider-definitions)'s TOML, 1 to 16384 bytes; else empty |

Each kind leaves one field empty, and a decoder refuses a request whose kind and fields disagree: kind `3` with any
origins, or kinds `1` and `2` with a definition. An OAuth client record's permitted origins are its definition's
endpoints and nothing else ([oauth.md](oauth.md#records)), so the request names none.

The origins value is a `u8` count, 1 to 32, then per origin a `u8` host length, 1 to 253, the host bytes, which must be
UTF-8, and a `u16` port, never `0`. Nothing may follow the last origin. The decoder checks only these bounds: the host
stays text on the wire, and the service parses it with the same origin rule the CLI used, so a modified CLI gains
nothing by skipping it. HTTPS is implied and never sent ([§6](iron-vault-specification.md#6-credential-records-and-configuration)).

The service, not the CLI, decides what to prompt for, by kind:

- **static:** one secret prompt, `Secret for <name>`.
- **basic:** `Username for <name>`, then `Password for <name>`. Both are secret prompts, because the username is the
  secret when the password is empty (glossary: *Scrub patterns*).
- **oauth_client** ([oauth.md § Client enrollment](oauth.md#client-enrollment)): the service reads the definition with
  every rule, the public suffix check included, before any prompt; a refusal is `credential-invalid`, naming the field
  or rule. It then sends a notice of all that the record will seal: the definition in its canonical form, which names
  every endpoint, the redirect, the `authorize_params`, the mechanisms, the resource hosts and the timing, each line
  escaped, then the record's permitted origins. Then `Client ID for <name>`, not secret, so the CLI
  echoes it, and `Client secret for <name>`, secret. Like the other kinds it needs no owner presence: a client record on
  its own reaches nothing. A committed enrollment is logged as `credential.oauth-client-added` with the token
  endpoint's host, not as `credential.added`.

The success result:

| Tag | Field | Value |
|---|---|---|
| 2 | record ID | byte value, exactly 16 bytes: the new record's random version 4 UUID |

`add` runs only while the service is Ready
([§15](iron-vault-specification.md#15-service-states-and-errors)); in any other state it answers `wrong-state`
before any prompt. The rules for the name and the origins (for kind `3`, the name and the provider definition) are
checked before any prompt too, so an argument that breaks one is refused before the owner types a secret. The other
checks run after the prompts, so the owner may be asked for material that is not then stored. First, the material must
follow its rules. Then the service takes the service-wide lock, answering `busy` while an approval, another vault write
or a reload holds it, and checks that it is still Ready. A name already in the manifest, a record too large to store and a
failed write are found only then. The write goes through a vault opened for it alone, not the one
serving requests, so the new credential takes effect from the next approval: no active route can name it before then.
`status` lists it as healthy at once.

`add` never overwrites. Errors specific to `add`:

| Code | When |
|---|---|
| `name-taken` | the name is in the manifest, healthy or damaged |
| `credential-invalid` | the name, an origin or the material breaks its rule; the message names the rule, never a typed byte. Or the record is too large to store (over 64 KiB sealed); nothing was written |
| `vault-write-failed` | writing the record or the manifest failed; the message says whether the write may have committed |

#### replace

Replaces a credential record with a new one under the same name, after owner presence (spec
[§6](iron-vault-specification.md#6-credential-records-and-configuration),
[§16](iron-vault-specification.md#16-administration-recovery-and-migration)). The design, including why each step
is where it is, is [credential-commands.md](credential-commands.md). The arguments are `add`'s: tag 2 the name, tag 3
the kind, tag 4 the origins, with the same encoding and bounds, and no tag 5. Kind `3` is refused: an OAuth client
record is never replaced, but enrolled again under a new name ([oauth.md](oauth.md#client-enrollment)). The new kind
and origins need not match the old ones.

The exchange, after the request:

1. The service must be Ready, else `wrong-state`. The name and the origins are checked as for `add`
   (`credential-invalid`).
2. The service tries the service-wide lock, and answers `busy` if it is held. It holds the lock until its response.
3. A name the manifest does not list, healthy or damaged, ends the exchange with `unknown-credential`.
4. A record that an OAuth account record names as its client record ends the exchange with `credential-in-use`, naming
   that account record: it needs its client record to refresh ([oauth.md](oauth.md#client-enrollment)). Then the
   [vault change check](credential-commands.md#vault-change-check) ends the exchange with `credential-in-use` when a
   route that uses the name would not activate with the new kind and origins. The message names each route and why.
5. **Summary.** For `replace` alone, an OAuth account record that loaded, whatever its standing, ends the exchange
   with `credential-invalid` here: `login` replaces it, and `rm` removes it ([oauth.md](oauth.md#records)). Otherwise
   the service sends the [vault change summary](credential-commands.md#vault-change-summary), as one or more notices.
6. **Owner presence.** A prompt, secret, naming the asked approver: `Approval passphrase for "<label>"`. The service
   opens the approver key with it and drops it. A wrong passphrase, or a key that is not the asked approver's, ends the
   exchange with `approval-denied`. Nothing is reserved or signed, and there is no second try.
7. **Material.** The secret prompts for the new kind, as for `add`. Material that breaks its rule ends the exchange
   with `credential-invalid`.
8. The service checks again that it is Ready and that no `lock` and `unlock` ran during the prompts (`wrong-state`),
   then writes the new record and the manifest. A new record too large to store ends the exchange with
   `credential-invalid`, with nothing written. The old record file is removed after the commit.
9. The service runs the config check, and answers once it ends.

A damaged record can be replaced: that is how it is repaired. The success result:

| Tag | Field | Value |
|---|---|---|
| 2 | record ID | byte value, exactly 16 bytes: the new record's random version 4 UUID |

The old record ID was shown in the summary. Errors specific to `replace`:

| Code | When |
|---|---|
| `unknown-credential` | the manifest holds no credential of that name |
| `credential-in-use` | a route that uses the name would not activate after the change, or the record is the client record of an OAuth account record; the message names each route and, for `replace`, the rule it breaks, or the account record |
| `approval-denied` | owner presence failed |
| `approval-unavailable` | owner presence could not be checked, or a `lock` cancelled the change at the passphrase prompt; nothing was written |
| `wrong-state` | a `lock` cancelled the change at a secret prompt, or a `lock` and `unlock` ran during the prompts; nothing was written |
| `credential-invalid` | the name, an origin or the material breaks its rule; the message names the rule, never a typed byte. Or the new record is too large to store (over 64 KiB sealed); nothing was written. Or the record is an OAuth account record that loaded |
| `vault-write-failed` | writing the record or the manifest failed; the message says whether the write may have committed, and, when it may have, the state the config check left |
| `committed-not-active` | the change committed, but the config check after it left the service Unavailable; the message names the redacted reason |

#### rm

Removes a credential record, after owner presence (spec
[§6](iron-vault-specification.md#6-credential-records-and-configuration),
[§16](iron-vault-specification.md#16-administration-recovery-and-migration)); see
[credential-commands.md](credential-commands.md).

| Tag | Field | Value |
|---|---|---|
| 2 | name | UTF-8 text: the credential name |

The exchange follows `replace`'s steps 1 to 6, 8 and 9, without kind, origins or material. Step 4 refuses the
removal with `credential-in-use` while any route of the active config uses the name, healthy or damaged, and names
those routes: the owner first approves a config without them. A damaged record can be removed. Success has no result.
Its errors are `replace`'s, except that `credential-invalid` is only for the name.

#### caller-token

Issues a fresh caller token for the owner to enroll (spec
[§7](iron-vault-specification.md#7-caller-authentication-and-listeners),
[§6](iron-vault-specification.md#6-credential-records-and-configuration)). It takes no arguments and no prompt. The
service draws the token from the operating system's random source and returns it in the result; it keeps no copy, and
writes no config. Issuing enrolls nothing: the owner puts the token's `token_hash` on a token caller's
`[callers.<name>]` table and approves that config with `config approve`
([config-approval.md](config-approval.md)), which never needs a pending config to outlive one exchange. The token
authenticates its caller from the moment that config is active.

- **Rotate:** issue a new token and approve a config naming its hash. The old token works until that approval commits.
- **Revoke:** approve a config without the caller, or without its `token_hash`.

Neither changes a provider credential. The service cannot prove that an approved `token_hash` came from a token it
issued; the owner is trusted ([§5](iron-vault-specification.md#5-service-and-cli-separation-of-concerns)), and the approval
summary shows that a token changed.

It is allowed in every state the admin socket is served in, Locked and Unavailable included: it touches neither the
vault nor the policy, so the owner can prepare the config that fixes an invalid policy. The service logs
`caller.token-issued` at INFO, with neither the token nor its hash
([§18](iron-vault-specification.md#18-logging)).

The success result:

| Tag | Field | Value |
|---|---|---|
| 2 | caller token | byte value, exactly 47 bytes (`CALLER_TOKEN_LEN`): the token's text, `ivt_` and 43 base64url characters |

The result holds a secret, so the service encodes it into a buffer that clears itself on drop, as it does every frame
it sends. The decoder parses the token with `CallerToken::parse` straight from the clearing read buffer; a wrong length
or an invalid token is `malformed-frame`, and the error names only the tag.

Errors specific to `caller-token`:

| Code | When |
|---|---|
| `random-source-failed` | the operating system's random source failed; no token was made, and no weaker source is tried |

#### init

Creates the vault, its two recovery paths and its first committed approval (spec
[§16](iron-vault-specification.md#16-administration-recovery-and-migration),
[§14](iron-vault-specification.md#14-recipients-startup-and-memory),
[§12](iron-vault-specification.md#12-configuration-approval-and-reload)). The design, including what a crash
part-way through leaves and what a re-run does with it, is [vault-initialization.md](vault-initialization.md). It is
allowed only while the service is Locked; in any other state the exchange ends with `wrong-state` before any prompt. It
leaves the service Locked.

The request's one argument:

| Tag | Field | Value |
|---|---|---|
| 2 | host unlock | flag, exactly 1 byte: `1` to also enrol the host unlock identity from the [unlock handoff](docker-compose.md#enrollment) as a third recipient, else `0`. The CLI sends `1` only for `init --host-unlock`, which a dev-mode build does not accept, and a Development service refuses it |

The exchange, after the request:

1. The service reads the [initialization state](vault-initialization.md#initialization-state). Initialized or
   Unrecognized ends with `already-initialized` before any prompt. On Unfinished, a notice says that an unfinished
   initialization is discarded once the new recovery key is confirmed, and that a run another init is still writing is
   never discarded: this init then ends with `busy` or `already-initialized`
   ([vault-initialization.md](vault-initialization.md#the-exchange), step 1). (The CLI has already checked for a
   controlling terminal, and never sends the request without one; see [the CLI's `init`](#init-1).) With the host
   unlock flag, the service then reads the unlock handoff, and an absent or refused handoff ends the exchange with
   `init-failed` before any prompt, naming the reason and nothing of the file's bytes. Before the handoff is read, a
   Protected or Container install whose memory is not locked ends the exchange with `memory-unprotected`.
2. **Passphrases.** Four prompts, all secret: `Vault passphrase`, `Repeat the vault passphrase`, `Approval passphrase`,
   `Repeat the approval passphrase`. A value that breaks a
   [passphrase rule](vault-initialization.md#passphrase-rules) ends the exchange with `passphrase-rejected`, whose
   message names the rule and nothing typed. There is no second try in the same exchange.
3. The service generates every key, then sends the recovery key: one or more notices (the key is shown once and the
   service keeps no copy; store it in an independent password manager or on paper), then one
   [reveal](#reveal-kind-7) holding the key's `AGE-SECRET-KEY-1…` text.
4. **Confirmation.** A prompt, not secret: `Type yes once you have saved the recovery key`. Any answer other than
   exactly `yes` ends the exchange with `declined`.
5. Only now does the service write anything. It tries the service-wide lock, failing at once with `busy` if it is
   taken, and checks the service state and the initialization state again under it: the prompts held no lock, so
   another init may have finished, or the service may have left Locked. That re-check can end the exchange with
   `already-initialized` or `wrong-state` after the reveal. Then it runs the
   [write order](vault-initialization.md#write-order), committing approval version 1 on the initial config, and
   answers once `init.unfinished` is durably removed.

Nothing is written before step 5, so a refusal, or a cancelled prompt or closed CLI up to the owner's `yes`, leaves the
directories as they were. After the CLI has sent `yes` no prompt remains, so a cancel or a lost connection does not
stop step 5. What the owner does with the recovery key depends on how the exchange ended; see
[Failing after the reveal](vault-initialization.md#failing-after-the-reveal).

- **Discard it** after a refusal, a failed re-check or lock, a failed read of the service clock, a failed discard, a
  failed step of the write order before step 9, or a cancel, a lost connection or an answer that does not fit the
  request before `yes`.
- **Keep it and run `init` again** when the outcome is unknown, which is after any failure at step 9, when the write's
  task ends without a result, or after a cancel, a lost connection or an answer that does not fit the request after
  `yes`.

Step 5 takes a few seconds (three scrypt operations and about a dozen durable writes), inside the CLI's 60-second
timeout.

The success result:

| Tag | Field | Value |
|---|---|---|
| 2 | vault ID | byte value, exactly 16 bytes: the new vault's ID |
| 3 | committed version | `u64`: always `1` |
| 4 | recipients | byte value, one byte per recipient the identity envelope was wrapped for: its [role code](recipients.md#recipient-roles), in the order `operational`, `recovery`, then `host-unlock` when enrolled. Kinds only, never a key |

Errors specific to `init`:

| Code | When |
|---|---|
| `already-initialized` | the directories hold an initialized vault, an unfinished reset (the message says to run `iron-vault reset` again), or files no initialization explains; the message says which, and names the first such files. Raised by the re-check under the lock (step 5), after the reveal, it also says the recovery key shown opens nothing and is to be discarded |
| `busy` | step 5 found the service-wide lock taken (another init, an approval, a vault write, a reload or a config check) and did not wait. It comes after the reveal, so the message says the recovery key shown opens nothing and is to be discarded, and to run `iron-vault init` again |
| `memory-unprotected` | a Protected or Container install's memory is not locked against swap, so `init` would generate keys and take passphrases in swappable memory. Raised after the state and initialization checks and before the handoff is read, any prompt or any write; the message names the memory-lock limit or the locking error, and says nothing was written. Logged as `vault.unlock-refused` |
| `wrong-state` | the service is not Locked: at the request, before any prompt, or at the re-check under the lock after the reveal, when the message also says the recovery key shown opens nothing and is to be discarded |
| `passphrase-rejected` | a passphrase broke a rule; the message names the rule |
| `declined` | the owner did not answer the recovery key confirmation with `yes`; the message says the recovery key shown opens nothing and is to be discarded |
| `init-failed` | the host unlock flag was set and the service has no host unlock identity to enrol: its profile is Development, the handoff is absent, or it was refused (untrusted path, replaced or changed after its path was checked, too long, not an `age` secret key, unreadable). Raised before any prompt, so the message says nothing was written. Or the initialization state or the service clock could not be read, or the keys could not be generated; the message says nothing was written. Otherwise a write failed, or the write's task ended without a result. After a failed write, the message names the failed step (its number, or `discard`), says to run `iron-vault init` again, and says to discard the recovery key shown. It also says that the new run first discards an unfinished vault if there is one, and that a run that answers `already-initialized` changed nothing ([Running the command again](vault-initialization.md#running-the-command-again)). After any failure at step 9, or if the task ends without a result, the outcome is unknown, so the message says to keep the key and run `init` again. [Failing after the reveal](vault-initialization.md#failing-after-the-reveal) says how the owner settles an unknown outcome. A failure of the discard before step 1 names `discard` as its step |

#### export

Writes the vault as a migration bundle, which the CLI stores where the owner asked ([migration-bundle.md](migration-bundle.md);
spec [§16](iron-vault-specification.md#16-administration-recovery-and-migration)). It takes no arguments: the bundle path
stays in the CLI, and the bundle comes back as [bundle data frames](#bundle-data-kind-9). It is allowed only while the
service is Ready; in any other state the exchange ends with `wrong-state` before any prompt.

The exchange, after the request, is the eleven steps of [migration-bundle.md](migration-bundle.md#export): the snapshot
checks, the [migration authorization exchange](migration-authorization.md#admin-exchange) (a notice with the summary, then
the `Vault passphrase` prompt, switchable to each `tpm` approver's PIN), the prompts `Export passphrase` and `Repeat the export passphrase`, then the snapshot sent
as bundle data frames and the empty frame that ends it. A `lock` that cancels the exchange at either export passphrase
prompt ends it with `migration-unavailable`, as it does at the authorization prompt.

The success result:

| Tag | Field | Value |
|---|---|---|
| 2 | vault ID | byte value, exactly 16 bytes: the exported vault's ID |
| 3 | records | `u64`: how many credential records the bundle carries |
| 4 | bundle size | `u64`: the bundle's byte count, which the CLI checks against the bytes it received |

Errors specific to `export`: `export-failed`, with the migration authorization codes `migration-denied`,
`migration-unavailable` and `migration-rate-limited`, `passphrase-rejected`, `wrong-state` and `busy`.

#### import

Creates a vault on this machine from a migration bundle ([migration-bundle.md](migration-bundle.md#import)). It is allowed
only while the service is Locked, the state a service without a vault starts in; in any other state the exchange ends
with `wrong-state` before any prompt. It leaves the service Locked, as `init` does.

The request's one argument is `init`'s, with its tag, encoding and rule:

| Tag | Field | Value |
|---|---|---|
| 2 | host unlock | flag, exactly 1 byte, as for [`init`](#init) |

The bundle follows the request as [bundle data frames](#bundle-data-kind-9), the last of them empty. The service reads
them to the empty one at step 2, before any prompt; the remaining steps are those of
[migration-bundle.md](migration-bundle.md#import), the passphrase and recovery key steps being `init`'s.

The success result:

| Tag | Field | Value |
|---|---|---|
| 2 | vault ID | byte value, exactly 16 bytes: the imported vault's ID |
| 3 | records | `u64`: how many credential records the bundle carried |
| 4 | committed version | `u64`: the committed approval version |
| 5 | highest reserved version | `u64`: the highest reserved approval version |
| 6 | config digest | byte value, exactly 32 bytes: the BLAKE2b-256 digest of the committed config |
| 7 | recipients | byte value, one byte per recipient role enrolled, as `init`'s tag 4: kinds only, never a key |

Errors specific to `import`: `bundle-invalid`, `import-denied` and `import-failed`, with `wrong-state`,
`memory-unprotected`, `already-initialized`, `busy`, `passphrase-rejected` and `declined`.

#### reset

Discards the vault and the config so `init` can make a new vault (spec
[§5](iron-vault-specification.md#5-service-and-cli-separation-of-concerns),
[§16](iron-vault-specification.md#16-administration-recovery-and-migration)). The design, including the confirmation, the
removal order and what a crash leaves, is [reset.md](reset.md). It takes no arguments and asks for no owner factor: an
admin principal and a confirmation typed at a terminal are the whole gate. It is allowed while the service is Locked,
Ready or Unavailable; in Starting, Checking or Stopped the exchange ends with `wrong-state` before any prompt. It ends
with the service Locked.

The exchange, after the request ([reset.md](reset.md#the-exchange)):

1. The service checks its state and reads the [initialization state](vault-initialization.md#initialization-state)
   without the vault identity. No vault file there ends the exchange with `nothing-to-reset`. For an Initialized vault
   that is not open it also reads the vault ID from `manifest.age`; a failure that is not about what the file holds
   ([reset.md](reset.md#when-the-vault-id-cannot-be-read)) ends the exchange with `reset-failed`.
2. **Summary.** One or more notices: what will be discarded (or that its vault ID cannot be read), the service state, the credentials or record files that go
   with it, the config files, each foreign file that stays (escaped), and that nothing can be recovered afterwards, so
   the owner keeps their own copy of the config and of the `list` output.
3. **Confirmation.** A prompt, not secret: `Type <text> to discard this vault`, or `to discard these files` when the
   state is not Initialized. The text is the vault ID of an Initialized vault (compared ASCII case-insensitively).
   For one whose ID cannot be read because of what `manifest.age` holds, and for every other state, it is the state
   directory's absolute path (compared byte for byte). Any other answer ends with `declined`. Nothing is written
   before this point.
4. After the confirmation no prompt remains, so a cancel or a lost connection does not stop the rest, which runs in a
   task the service owns. The service waits for the service-wide lock, checks the service state, the initialization
   state and an Initialized vault's ID again (`wrong-state`, `nothing-to-reset`, `declined` naming the change, or
   `reset-failed` when a read fails), and withdraws the vault as `lock` does.
5. It records `vault.reset-confirmed`, fsyncs the config and state directories, writes `reset.unfinished`, removes
   the store-owned files and then `reset.unfinished`, clears the vault passphrase attempt limit and records
   `vault.reset`, or `vault.reset-failed` on a failure. It then waits for the lock drain.

The success result:

| Tag | Field | Value |
|---|---|---|
| 2 | vault ID | byte value: the 16 bytes of the vault ID that was confirmed, or empty when the confirmation was the state directory's path |
| 3 | files removed | `u64`: how many store-owned files were removed, `reset.unfinished` not counted |
| 4 | foreign files | UTF-8 text: the foreign files left in the state directory, as escaped names, one per line; at most the first 16 |
| 5 | cleared | flag: as `lock`'s, `1` when every snapshot was released within the lock drain and the vault identity was cleared |
| 6 | finish uncertain | flag: `1` when `reset.unfinished` was unlinked but the state directory fsync failed, so it may come back after a power loss |

Errors specific to `reset`:

| Code | When |
|---|---|
| `wrong-state` | the service is Starting, Checking or Stopped, at the request or at step 4 |
| `declined` | the confirmation does not match; or, with a vault file still there at step 4, the initialization state or the vault ID changed since the summary, or a vault ID that could not be read then is known; nothing was removed |
| `nothing-to-reset` | no vault file is there, at the request or at step 4; the message says to run `init`, or names the first file that is there and says to move it aside first |
| `reset-failed` | at the request or at step 4, the directories could not be read, or the vault ID could not be read and the path [cannot stand in for it](reset.md#when-the-vault-id-cannot-be-read), or the state directory's path is not UTF-8, so nothing was removed; or the discard's checks, the fsync of the config or state directory before `reset.unfinished` is written (the message says to try again later), writing it or a removal failed, and the message gives the cause, which names the file when it is about one, and says whether the vault is unchanged (`begin`) or the next `reset` resumes (every later step); or the task ended without a result, and the message says that the next `reset` resumes. At `begin` or with no result, over an Initialized vault whose [owner-lock file](tpm-unlock.md#lock-across-restarts) write failed or could not be confirmed, the message ends by saying that a restart, crash or reboot may open the vault unattended if host unlock is set up, and that running `reset` again writes the file again |

#### recovery check

Proves that the owner's offline recovery key opens the current vault (spec
[§16](iron-vault-specification.md#16-administration-recovery-and-migration)). The design, including what the check
proves, its record and the reminders that prompt it, is [recovery.md](recovery.md). It takes no arguments. It is
allowed while the service is Locked or Ready; in any other state the exchange ends with `wrong-state` before any
prompt. It never changes the service state. Before the prompt it also needs an Initialized
[initialization state](vault-initialization.md#initialization-state), or the exchange ends with
`recovery-check-unavailable` naming the state, and in a protected install whose memory is not locked it ends with
`memory-unprotected`, as `unlock` does. The checks run in this order: state, initialization state, memory.

1. **Recovery key.** A prompt, secret: `Recovery key`. Empty, non-UTF-8 or unparsable input ends the exchange with
   `recovery-key-invalid`, whose message says the text is not an `AGE-SECRET-KEY-1…` recovery key and holds nothing
   typed. There is no second try in the same exchange.
2. The service tries the service-wide lock, failing at once with `busy` if it is taken, and checks the service state
   (Locked or Ready) and the initialization state again under it. It reads `identity.age` and unwraps it with the key,
   then opens `manifest.age` with the unwrapped identity. If the key opens no stanza of the envelope, or the
   identity it unwraps does not verify the manifest's MAC, the exchange ends with `recovery-check-failed`, whose
   message is only `the recovery key could not be shown to open this vault`.
   [Damage can cause this too](recovery.md#what-the-check-proves), even for the right key. A file that cannot be
   read, or is malformed in any other way, ends it with `recovery-check-unavailable`, naming the file and the error
   kind. The unwrapped identity is dropped either way, and nothing but the recovery check record is written.
3. On success the service writes the [recovery check record](recovery.md#the-recovery-check-record) and answers.

The success result:

| Tag | Field | Value |
|---|---|---|
| 2 | vault ID | byte value, exactly 16 bytes: the ID in the manifest the key opened |
| 3 | check time | `u64`: Unix seconds, UTC, of the check, as written to the record |
| 4 | recorded | flag: `0` when writing the record failed; the check still passed, and reminders count from the last recorded check |

Errors specific to `recovery check`:

| Code | When |
|---|---|
| `wrong-state` | the service is not Locked or Ready: at the request, before any prompt, or at the re-check under the lock |
| `recovery-check-unavailable` | the vault is not Initialized, before any prompt or at the re-check, or the check could not be run; the message names the initialization state or the file and error kind |
| `memory-unprotected` | a protected install's memory is not locked, before any prompt |
| `recovery-key-invalid` | the text is not a recovery key |
| `busy` | the service-wide lock is taken (an approval, a vault write, an init, a reload or a config check); try again |
| `recovery-check-failed` | the key could not be shown to open this vault, which damage to a vault file can also cause |

#### recovery unlock

Opens a Locked vault with the owner's recovery key when the vault passphrase is forgotten, and sets a new vault
passphrase in the same step (spec [§16](iron-vault-specification.md#16-administration-recovery-and-migration)). The CLI
sends it for `iron-vault unlock --recovery`. It takes no arguments and is allowed where `unlock` is, in Locked only.
[recovery-unlock.md](recovery-unlock.md) is the design: its [CLI and protocol](recovery-unlock.md#cli-and-protocol)
section gives the checks before the prompts, the prompts (`Recovery key`, a notice, `New vault passphrase` and `Repeat
the new vault passphrase`), the success result (tags 2 to 4) and the codes it answers, and its
[write order](recovery-unlock.md#write-order) gives what the service writes and what each failure leaves. It adds no
error code.

#### forget-machine

`forget-machine` (command 22) is allowed in Ready only, as `recipient list` is. It takes one argument, tag 2, the key's
`age1…` text ([forget-machine.md](forget-machine.md)). The service tries the service-wide lock, runs the inventory
check and answers `machine-not-forgotten` when the key is still enrolled; otherwise it answers:

| Tag | Field | Value |
|---|---|---|
| 2 | independence | UTF-8 text: empty when the [independence rule](recipients.md#independence-rule) holds for the inventory as it is, else the failed part's sentence |
| 13 to 17 | recovery check | as in [status](#status): the record's form, time, days elapsed, whether a reminder is due, and the detail when unknown |

Errors specific to `forget-machine`:

| Code | When |
|---|---|
| `wrong-state` | the service is not Ready |
| `recipient-invalid` | the argument is not an `age1…` X25519 recipient key |
| `machine-not-forgotten` | the key is still a recipient; the message names its role and says to run `recipient remove` with the same key; it never repeats the key or the label |
| `recipient-inventory-damaged`, `vault-write-failed`, `busy` | as for `recipient list` |

#### login

Signs a provider account in to an [OAuth account record](glossary.md) by [paste-back login](glossary.md) (spec
[§16](iron-vault-specification.md#16-administration-recovery-and-migration),
[future spec §1.1](future-specifications.md#11-service-owned-consent)). The design, including why each step is where it
is, is [oauth.md](oauth.md#login). Every argument is public: the pasted address is owner input, never an argument, and
the code, the verifier, the state, the client secret and every token stay in the service.

| Tag | Field | Value |
|---|---|---|
| 2 | name | UTF-8 text: the account record's credential name |
| 3 | client | UTF-8 text: the OAuth client record's credential name |
| 4 | scopes | byte value: the requested scopes below |
| 5 | origins | byte value: the permitted origins, encoded and bounded as [`add`'s](#add) |
| 6 | account | UTF-8 text: the account the owner means to sign in, Google's email or GitHub's login |

The scopes value is a `u8` count, 0 to 64, then per scope a `u8` length, 1 to 255, and the scope's bytes, which must
be UTF-8. Nothing may follow the last scope. As for origins, the decoder checks only these bounds; the service checks
each scope against the client's provider definition. No scope is a valid request: a definition whose `scopes` is
`none` takes none.

The exchange, after the request, follows [oauth.md](oauth.md#login)'s steps:

1. The service must be Ready, else `wrong-state`. The client record, the definition's scope rule, the origins and the
   name are checked before any notice (`client-invalid`, `credential-invalid`, `name-taken`). The name may be new or
   hold a healthy OAuth account record, which the login replaces.
2. **Consent URL.** The service makes the verifier and the state (`random-source-failed` if it cannot), then sends the
   consent URL as one or more notices.
3. **Paste.** A prompt, not secret, so the CLI reads it with echo on: `Address your browser was sent to`. An address
   that does not parse, or lacks the redirect's parts, ends the exchange with `address-invalid`; a state that does not
   match ends it with `state-mismatch`; an `error` parameter ends it with `consent-refused`. There is no second try.
4. **Redemption.** A notice, `exchanging the code`, then the service reads the client record and the name again,
   before anything is sent. A name that now holds a record that is damaged or is not an OAuth account record ends the
   exchange with `name-taken`, and a missing, damaged or changed client record ends it with `client-invalid`. An
   account record removed or replaced since step 1, or one that appeared under a name that was free then, ends it with
   `vault-write-failed`. The code is never redeemed in any of these cases, so there is no new grant to revoke. Records
   are compared by record ID, which a refresh keeps, so a refresh doesn't end the login here. Then comes the token
   request; a failed or refused provider request ends the exchange with `provider-request-failed`.
5. **Verifying the account.** An account the service cannot verify ends the exchange with `account-unverified`; a
   verified display name that is not `account` ends it with `account-mismatch`; granted scopes that lack a requested
   one end it with `scopes-missing`. A verified account and client that another account record holds end it with
   `account-taken`.
6. **Owner presence, when needed.** A login over an account record first takes the service-wide lock (`busy` while it
   is held) and runs `replace`'s step 4 for the name, as an OAuth account record with the requested origins
   (`credential-in-use`); a record replaced or removed since step 4 ends it with `vault-write-failed`, and a verified
   account and client that another account record in the serving snapshot holds end it with `account-taken`. When
   the record moves to another account or client, or gains a scope or an origin, the
   [vault change summary](credential-commands.md#vault-change-summary) goes out as notices, followed by the old and
   new account (display name, issuer and subject), the old and new client record, and the scopes and origins added,
   each list `none` when empty. Then comes the [owner presence](credential-commands.md#owner-presence) prompt, secret
   and switchable when more than one approver can be asked, as for `replace`. These are the existing notice, prompt and
   switch frames: `login` adds no frame kind. When presence fails, nothing is written.
7. The service takes the service-wide lock, unless step 6 holds it (`busy` while it is held), writes the record, a
   replaced record under a new record ID, and runs the config check. Once the check settles in Ready and the lock is
   released, it revokes an abandoned grant (a failed revocation is a notice, never an error), then answers. The write
   checks again that the record is the one step 6 planned. For a name that was free at step 4, a record that has
   appeared since ends the exchange with `name-taken`. Before step 6's summary and again at the write, the client
   record must still be the one step 4 read, by record ID, and must load: one removed or changed since, as by an `rm`
   while the provider answered, ends the exchange with `client-invalid` and nothing is written.

Each notice restarts the CLI's [read timeout](#cli-client), so the slow steps after the paste each get the whole of it.

The success result:

| Tag | Field | Value |
|---|---|---|
| 2 | display name | UTF-8 text: the verified account's display name, Google's `email` or GitHub's `login` |
| 3 | issuer | UTF-8 text: the verified account's issuer |
| 4 | granted scopes | byte value: the scopes the provider reported granting, encoded and bounded as the request's; a count of 0 when it reported none |
| 5 | outcome | `u8`: `1` added, `2` same-account, `3` account-changed, `4` widened |

The outcome names the change. The `credential.login` audit event's `login_outcome` writes the same outcomes as
snake_case labels, such as `same_account` ([oauth.md](oauth.md#audit-events)):

- **added:** the name held no record.
- **same-account:** the record held the same verified account with the same client, and gained nothing; no owner
  presence was asked.
- **account-changed:** the record held another verified account, or the same one signed in through another client
  record; owner presence was asked.
- **widened:** the record gained a scope or an origin; owner presence was asked.

A login that keeps the account but moves the record to another client needs owner presence
([oauth.md](oauth.md#login) step 6) and reports `account-changed`, whether or not it also gains a scope or an origin:
the grant the record held is abandoned either way.

No result field can hold a token, the code, the verifier, the state or the client secret: each is a provider-reported
name or a fixed byte. Errors specific to `login`:

| Code | When |
|---|---|
| `client-invalid` | the client name breaks its rule; or the client record does not exist, is damaged, is not an OAuth client record, could not be read, or changed between steps 1 and 4, or between step 4 and the write |
| `credential-invalid` | the name, a scope or an origin breaks its rule or the client's provider definition; scopes missing where the definition requires them; the message names the rule |
| `name-taken` | the name holds a record that is damaged or is not an OAuth account record; a login replaces only a healthy account record; or a record appeared after step 4 under a name that was free then |
| `credential-in-use` | a login over an account record: a route that uses the name would not activate with the requested origins |
| `address-invalid` | the pasted address does not parse, is not at the redirect, or lacks exactly one `state` and one `code` |
| `state-mismatch` | the pasted address's `state` is not the one the service made |
| `consent-refused` | the pasted address carries an `error`: the owner or the provider refused consent; the message is fixed |
| `provider-request-failed` | the token request or the account request was not sent, failed or was refused, or the token response did not parse, has no refresh token or breaks an account record's rule; the message names the request (token or account) and the HTTP status, error kind or rule, never a response byte. A refusal with `invalid_grant` or `bad_refresh_token` names that code in fixed text the service picks, which is not a response byte; any other code is left out |
| `account-unverified` | the `id_token` is missing or malformed, or one of its claims is missing or fails a check; the account response did not parse, or its subject or display name is missing or has the wrong type; the issuer, subject or display name breaks its field rule; or the wall clock could not be read to check an `id_token`'s expiry. The message names the check that failed |
| `account-mismatch` | the verified display name is not the requested account, ignoring ASCII case |
| `scopes-missing` | the provider granted fewer scopes than requested; the message names the missing ones |
| `account-taken` | another account record holds the verified account with the same client |
| `approval-denied`, `approval-unavailable`, `tpm-locked-out` | owner presence failed, could not be checked, or the TPM refused the try, as for `replace` |
| `random-source-failed` | the operating system's random source failed while making the verifier or the state, before any notice |
| `vault-write-failed` | as for `replace`; also when the account record under the name was removed or replaced during the login, or one appeared between steps 1 and 4 under a name that was free |
| `committed-not-active` | as for `replace` |

### Prompt (kind 2)

| Tag | Field | Value |
|---|---|---|
| 1 | label | UTF-8 text the CLI shows the owner |
| 2 | secret | flag: when `1`, the CLI turns terminal echo off while the owner types |
| 3 | switchable | flag: when `1`, the CLI may answer with a [switch](#switch-kind-8) instead of owner input |

Every prompt carries `switchable`. It is `1` only on an [approver prompt](approval-signers.md#the-approver-prompt)
when more than one approver can be asked, or on a
[migration authorization prompt](migration-authorization.md#which-method-is-asked) when more than one source-owner
method can be asked. Every other prompt sends `0`.

### Notice (kind 6)

| Tag | Field | Value |
|---|---|---|
| 1 | text | UTF-8 text the CLI shows the owner, continuing the previous notice's text; `\n` ends a line |

A notice carries text the service needs the owner to read before a prompt, such as an approval summary. It is never
answered. Unlike a prompt label, it may hold many lines, and a command may send as many notices as it needs, so text
of any length reaches the owner without changing the frame bound. A single prompt label could not carry it: a label is
one line, because the CLI removes control characters from it, newlines included.

The CLI writes the texts of consecutive notices one after another and adds nothing between them, so a notice
boundary means nothing to the owner. The service may therefore split text anywhere between two UTF-8 characters, even
inside a line, and does so whenever the next piece would make the body longer than the frame bound. A long line, such
as a route's path patterns after escaping, is split this way across notices. It is never truncated, because the owner
must see everything the service will sign.

### Owner input (kind 3)

The body is the value the owner typed, whole and unframed; it may be empty. It is never parsed as fields. The decoder
copies it once, straight from the received bytes into a buffer that clears itself on drop (`Zeroizing<Vec<u8>>`),
and wraps that in `OwnerInput`, a secret-bearing type (`design/secret-handling.md`). The receiving operation turns it
into its own secret type, such as a passphrase.

The encoder writes the frame into a buffer the caller supplies, so a caller sending owner input passes a clearing
buffer. The transport that reads frames off the socket clears its read buffer for the same reason.

### Reveal (kind 7)

The service shows the owner a secret value it generated, once, such as the recovery key at `init`. Like owner input,
the body is the value itself, whole and unframed, and never parsed as fields; it is never empty. The CLI never answers
it.

The service encodes the frame into a buffer that clears itself on drop, straight from the secret's own type, and drops
both once the frame is written. The CLI decodes the body once, straight from the received bytes into a clearing buffer
(`Zeroizing<Vec<u8>>`), wrapped in `RevealedSecret`, a secret-bearing type (`design/secret-handling.md`). It shows the
value on the owner console, followed by a newline and then the same value as a QR code, and drops it. Every reveal is
shown as text and QR code (specification §16), so the owner can scan a recovery key into a phone password manager
instead of retyping it. The CLI draws the QR code itself from the text it holds: the service never sends a rendered
code, because a notice is not a secret type. The code is level M, in the automatic encoding mode, with a quiet zone,
two module rows to a text line, and it goes to the same descriptor as the text. A value too long for any QR code is
shown as text with a one-line note in place of the code. A value with any byte outside printable ASCII is
refused and nothing of it is shown: removing the other bytes would show a value that differs from the secret, which the
owner would save in good faith. It never writes it to stdout, a pipe or a diagnostic: when the owner console cannot
show it, the CLI cancels the command before showing anything (see [Owner input](#owner-input)).

### Switch (kind 8)

The CLI's answer to a switchable prompt when the owner asks for the next approver in approver order, instead of owner
input ([approval-signers.md](approval-signers.md#switching)). The body is empty, so nothing typed travels with it; a
switch frame with a body is `malformed-frame`. A switch frame answering a prompt that is not switchable, or arriving
anywhere else in the exchange, is `unexpected-frame`. The service answers it with the next approver's prompt.

In the service a handler asks a switchable prompt with `Exchange::prompt_or_switch_unless`, which returns
`PromptAnswer::OwnerInput` or `PromptAnswer::Switch`; `Exchange::prompt` and `prompt_unless` take no switch.

One [prompt deadline](glossary.md) covers the whole approver prompt, however many switches come between: it starts at
the first switchable prompt, a switch does not restart it, and owner input ends it. `prompt_or_switch_unless` enforces
this itself, so a handler that loops on switches needs no bound of its own, and switching never holds the service-wide
lock longer than one prompt can.

### Bundle data (kind 9)

A piece of a migration bundle, in the direction the command names: service to CLI for `export`, CLI to service for
`import`. The body is up to 65 536 raw bundle bytes, never parsed as fields, so a bundle of up to 260 MiB crosses an
admin socket whose frame body is at most 64 KiB. An empty bundle data frame ends the bundle; a body above the bound is
`malformed-frame` from the header alone, as for any frame. A bundle data frame in any other place in the exchange, or
after the empty one, is `unexpected-frame`. The bytes are ciphertext and public metadata, so the codec holds them in
ordinary buffers; `BundleChunk`'s `Debug` shows the length only.

In the service, `Exchange::send_bundle_chunk` and `Exchange::receive_bundle_chunk` move one frame each. Each must finish
within the request deadline (30 seconds) and the whole bundle within the **bundle transfer deadline** (10 minutes,
`Limits::transfer_deadline`), which starts with the exchange's first bundle data frame. The error says which passed
(`ExchangeError::TimedOut` for a frame, `ExchangeError::TransferTimedOut` for the transfer), and tells those apart from a
closed CLI (`Closed`) and a frame out of turn (`Unexpected`).

A frame is either whole on the socket or the exchange writes nothing more. A transfer deadline that has already passed
when a frame is about to move (it is checked before each frame) returns the error with no byte written, so the handler
may still answer `export-failed` and the CLI reads it. A write that is cut off part-way by its deadline, or fails, may
leave the front of a frame on the socket; the exchange records that before each write and clears it only once the
frame is whole, so it then writes nothing more (`ExchangeError::Cut`), no response either (a WARN is logged), and
closes, because the CLI would read the response as the rest of the frame. So `export-failed` for a missed deadline reaches the CLI only when the deadline was missed at a frame
boundary, and the CLI sees a closed connection otherwise, as it does when no admin request arrives.

### Admin response: success (kind 4)

A command without a result answers with an empty body. A command with a result answers with fields:

| Tag | Field | Value |
|---|---|---|
| 1 | command | `u16` ID of the command this answers |
| 2 and up | result | defined with the command |

`export`'s and `import`'s results are defined with their [commands](#export), `config approve`'s result is defined
[with the command](#config-approve), `caller-token`'s [with its
command](#caller-token), `init`'s [with its command](#init), `replace`'s [with its command](#replace),
`recovery check`'s [with its command](#recovery-check), and `login`'s [with its command](#login).

Naming the command keeps the codec context-free: a success body decodes on its own, without knowing which request it
answers, and the CLI can check that it answers the request it sent. A body that names a command without a result, or
an unknown command, is an error.

`ping`'s result:

| Tag | Field | Value |
|---|---|---|
| 2 | deployment profile | `u8`: `1` protected, `2` development, `3` container |

#### status

`status` changes nothing and is answered in every state ([§15](iron-vault-specification.md#15-service-states-and-errors)), including Locked and Unavailable, so the owner can
diagnose why requests fail. The result is the **status report**: fields, never one preformatted string, so the CLI
renders them and tests assert on values. Every collection is in name order, and the report holds no secret value, record
digest or permitted origin. Tag 20 holds listener addresses and socket paths. Like the rest of the report, it is sent
only to an [admin principal](#admin-socket), and no log record or audit event carries the report.

| Tag | Field | Value |
|---|---|---|
| 2 | service state | `u8`: `1` starting, `2` locked, `3` checking, `4` ready, `5` unavailable, `6` stopped |
| 3 | unavailable reason | `u8`: `0` none, `1` policy invalid, `2` recovery needed; non-zero exactly when the state is `5` |
| 4 | deployment profile | `u8`: `1` protected, `2` development, `3` container |
| 5 | vault ID | byte value: empty while the vault is locked, otherwise the 16 raw bytes of the vault ID |
| 6 | committed approval version | `u64`: `0` when none is committed, and while the vault is locked |
| 7 | highest reserved approval version | `u64`: `0` while the vault is locked |
| 8 | memory protection | `u8`: `1` locked against swap, `2` unavailable; `3` is retired and must not be reused |
| 9 | memory protection detail | UTF-8 text: why memory is not locked; empty only when it is locked |
| 10 | credentials | byte value: the credential list below; empty while the vault is locked |
| 11 | route faults | byte value: the route fault list below; empty while the vault is locked or no route has a fault |
| 12 | initialization | `u8`: `0` initialized (locked or open), `1` not initialized, `2` initialization unfinished, `3` [reset unfinished](reset.md#unfinished-reset) (run `iron-vault reset` again), `4` [import unfinished](migration-bundle.md#the-unfinished-import) (run `iron-vault import` again); non-zero only while no vault is open |
| 13 | recovery check record | `u8`: `0` unknown, `1` never checked, `2` checked |
| 14 | recovery check time | `u64`: Unix seconds, UTC: `last_checked` when tag 13 is `2`, `since` when it is `1`, `0` when it is `0` |
| 15 | days since recovery check | `u64`: whole days from tag 14's time to the service's clock, `0` for a time in the future and when tag 13 is `0` |
| 16 | recovery reminder due | flag: `1` when a [recovery reminder](recovery.md#reminders) is due |
| 17 | recovery check detail | UTF-8 text: why tag 13 is `0`, a fixed phrase; empty otherwise |
| 18 | host unlock outcome | byte value: empty when the profile tries no host unlock (Development); else the startup outcome, `1` unlocked, `2` absent, `3` unseal failed, `4` owner locked, or `5` followed by a refusal code (`0` memory unprotected, `1` untrusted, `2` unreadable, `3` not an identity, `4` not initialized, `5` not a recipient) |
| 19 | listeners not open | byte value: the listener failure list below; empty when every listener the config names is open |
| 20 | open listeners | byte value: the open listener list below; empty when no listener is open |

The vault ID, both approval versions, the credentials and the route faults are sealed behind the vault identity
(`approval.age`, the manifest), so they are unknown while no vault is open. No vault is open in Starting, Locked and
Unavailable: in Unavailable a failed config check dropped the vault and its records and kept only the vault identity
for the next check, so the service holds no ID, version, credential or route fault state to report there. The CLI
shows these as unknown rather than guessing. An empty vault ID is how the report says no vault is open; an open vault
with no credentials has a non-empty vault ID and an empty list.

While no vault is open the service reads the state and config directories for the initialization state
([vault-initialization.md](vault-initialization.md)), without the vault identity. Nothing on disk reports `1`, an
`init.unfinished` marker reports `2`, a `reset.unfinished` marker reports `3`, and an initialized vault reports `0`. Unrecognized files, or a directory that
cannot be listed, also report `0`: `status` has no error to give, and `unlock` and `init` name the files when the owner runs them.

Memory protection is reported from the process hardening report and never claims swap protection unless `mlockall`
succeeded ([§14](iron-vault-specification.md#14-recipients-startup-and-memory)).

The recovery check fields are known in every state, because the
[recovery check record](recovery.md#the-recovery-check-record) is plaintext: the service reads `recovery.toml` on each
`status`, bounded and without the service-wide lock, and computes the days and the due flag with its own clock and the
reminder interval in force ([recovery.md](recovery.md#status)). Tag 13 is `0` when the vault is not Initialized
(detail `the vault is not initialized`), when the record is missing (`no check record yet`) and when it is unusable
(`the check record is unusable (<error kind>)`); only an unusable record sets the due flag while tag 13 is `0`. A
missing or unreadable record never fails `status`.

The credential list is one entry per credential in the vault manifest, in credential-name order:

| Size | Part |
|---|---|
| 1 | name length `n`, 1 to 64 |
| `n` | credential name |
| 1 | standing: `0` healthy, `1` damaged: record missing, `2` damaged: record substituted, `3` damaged: record unreadable, `4` needs login: refused, `5` needs login: uncertain, `6` unusable: client missing, `7` unusable: client damaged, `8` unusable: not a client record, `9` unusable: origin outside resource hosts |
| 2 | `u16` count `r` of routes this credential makes unavailable |
| `r` times | route name length (1 byte) then the route name, in route-name order |

A healthy credential makes no route unavailable. A credential that [needs login](oauth.md#needs-login) carries its
cause: *refused* when the provider refused its refresh token, *uncertain* when its record was found with the refresh
marker set. The config check finds a marker that is set; a cause a refresh learns afterwards is held only in its
[token slot](oauth.md#where-the-token-lives), so the service reads the slots on each `status` and `list` while it serves, and
reports a credential the check found healthy with the slot's cause and every route that names it as unavailable.

An [unusable](glossary.md#terms) OAuth account record carries why it cannot serve although it loaded: its client record
is missing, damaged or not an OAuth client record, or one of its permitted origins is outside the client definition's
`resource_hosts` ([oauth.md](oauth.md#failures)). An account record that is both unusable and marked shows as unusable,
since a login through the same client and origins would be refused.

The credential list shares the [64 KiB frame bound](#frame) with the rest of the report. A report that would not fit
is never truncated; `status` has no error to give for it yet, so the service closes the connection, which the CLI
reports as a failed exchange. `list` answers `list-too-large` instead.

Except for an open Unix socket that is bound to a longer spelling of its configured path, a listener takes fewer bytes
in the two listener lists than in its config. systemd can pass such a socket, and a listener rebuild keeps one when the
new config only shortens the spelling of its path. The config is at most 61 440 bytes, and each listener is in at most
one list. So without such sockets, the lists never cause this on their own, and a report always fits while no vault is
open. With enough such sockets, a report might not fit, even while no vault is open.

The route fault list is one entry per route that is unavailable for a cause of its own, in route-name order. A route
listed here is never listed under a healthy credential; one whose credential is also damaged appears in both lists.

| Size | Part |
|---|---|
| 1 | route name length `n`, 1 to 64 |
| `n` | route name |
| 1 | fault: `1` pinned CA unavailable |

The entry names no CA path, PEM bytes or load error; the owner's log names the route and its `ca_file` field.

The listener failure list is one entry per listener that the config names and that is not open, in listener-name order.
It is known in every state, and it is the set the last listener open or rebuild left out: the provisional listeners from
the published config until the first Ready since the service started, then the approved ones, replaced whole on each
entry to Ready. A listener that is not open does not change the service state. The exception is a rebuild that ended
without a result: the list then holds every approved listener, each as `bind-refused`, and the service is Unavailable
(recovery needed).

| Size | Part |
|---|---|
| 1 | listener name length `n`, 1 to 64 |
| `n` | listener name |
| 1 | reason: `1` `tls-key-mismatch`, `2` `tls-file-unreadable`, `3` `tls-certificate-invalid`, `4` `tls-key-unusable`, `5` `address-in-use`, `6` `plain-http-off-loopback`, `7` `socket-path`, `8` `socket-activation-missing`, `9` `socket-activation-mismatch`, `10` `bind-refused` |

The reason is a fixed category chosen from the open error. It carries no path, address, file content or key; the owner's
log names those.

The open listener list is one entry per open listener, in listener-name order. It is known in every
state: the provisional listeners until the first Ready since the service started, then the approved ones, and none once
Stopped. Each entry comes from the listener as it was last opened or rebuilt, so a listener kept through a listener
rebuild has the settings it now serves with. The service sets both listener lists under one lock, and reads both under
it for each `status`, so a listener is never in both. The list is empty after a rebuild that ended without a result.

If the task that accepts connections crashes, every listener closes. The open list is then empty, but the listeners are
not added to the failure list, since none of them failed to open. An open listener's socket file can be deleted or
replaced while the socket stays open, so an entry does not show that a caller can reach the listener.

| Size | Part |
|---|---|
| 1 | listener name length `n`, 1 to 64 |
| `n` | listener name |
| 1 | kind: `1` TCP without TLS, `2` TCP with TLS, `3` Unix socket |
| 1 | bound endpoint length `e`, 0 to 108 |
| `e` | bound endpoint, UTF-8: for kinds `1` and `2`, `<ip>:<port>`, or `[<ipv6>]:<port>` with any scope ID, as Rust's `SocketAddr` prints it, and never port `0`; for kind `3`, the absolute socket path |

The service reads each bound endpoint from its socket when it makes the list. A length of `0` means that it could not be
read, or that it is not a UTF-8 path the config allows. The second case cannot happen for a socket the service bound or
adopted, whose path names the same file as the config's. The configured address or path is never sent in its place, and
can be spelled differently, as `/run//a.sock` and `/run/a.sock` are for a socket from systemd or one kept through a
listener rebuild. A request socket's path is at most 108 bytes, the size of Linux's `sun_path`.

The list is refused (`invalid value`) if it has more than 4096 entries, more than a config can name. It is also refused
if its names are not strictly ascending, so no name appears twice, or if an entry is cut short or does not match the
table. An address must be exactly the text its parsed value prints.

#### list

`list` shows the owner what the vault holds, so the owner can write routes that will activate and see what `rm` or
`replace` would touch ([§16](iron-vault-specification.md#16-administration-recovery-and-migration)). It takes no arguments and changes nothing. Like `status` it is answered in every state
([§15](iron-vault-specification.md#15-service-states-and-errors)), because it reads only what the service context holds of an open vault. It never carries a secret value or a
record digest. `status` leaves permitted origins out; `list` is the one command that reports them.

| Tag | Field | Value |
|---|---|---|
| 2 | vault open | flag: `1` when a vault is open |
| 3 | entries | byte value: the entries below; empty while no vault is open, and for an open vault with no credentials |

While no vault is open (Starting, Locked, Unavailable, and a vault not yet initialized) the flag is `0` and there are no
entries. One entry per credential in the vault manifest, in credential-name order:

| Size | Part |
|---|---|
| 1 | name length `n`, 1 to 64 |
| `n` | credential name |
| 1 | standing, with the codes of the [credential list](#status) |
| 1 | kind: `0` unknown because the record is damaged, `1` static, `2` basic, `3` oauth_client, `4` oauth_refresh |
| 1 | origin count `o`: `0` for a damaged record |
| `o` times | host length (1 byte), the host, then the `u16` port, in ascending host and port order |
| kind `3` only | the client details below |
| kind `4` only | the account details below |

A damaged record's origins cannot be trusted, so a damaged entry has kind `0` and no origins; a healthy entry, and one
that needs login or is unusable (its record loaded), has a kind and at least one origin. A decoder refuses any other
combination, including an origin count above `0` with kind `0`.

An OAuth client record's details tell the owner whose app it is and how its provider treats refresh tokens:

| Size | Part |
|---|---|
| 1 | token host length `t` |
| `t` | the host of the token endpoint the client's provider definition names |
| 1 | rotation: `1` never, `2` always |

An OAuth account record's details tell the owner whose account each route that names it reaches, and through which
client record. None of it is secret; the display name and issuer are provider text, which the CLI escapes:

| Size | Part |
|---|---|
| 1 | client name length `c`, 0 to 64: `0` when the manifest lists no record with the ID the account names |
| `c` | the client record's credential name |
| 2 | `u16` display name length `d`, 1 to 512 |
| `d` | the verified account's display name, UTF-8 without control characters |
| 2 | `u16` issuer length `i`, 1 to 512 |
| `i` | the verified account's issuer, UTF-8 without control characters |
| 2 | `u16` scopes length `s`, `0` when no scope was granted |
| `s` | the granted scopes, in ascending order, joined by single spaces (the form of [RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3)) |

The subject is left out: the display name and issuer are what the owner recognizes, and the approval summary shows the
subject before any route reaches the account ([config-approval.md](config-approval.md#approval-summary)). A decoder
refuses details that break these bounds, a scope that is not a valid scope, and scopes out of order or repeated.

The encoded entries must fit the 64 KiB frame bound. If they would not, the service answers `list-too-large`, naming
the count, and never sends a truncated list. An account entry's details take at most 1,095 bytes beside its scopes, so
the bound still holds dozens of account records; a vault whose scopes would not fit gets `list-too-large`, never a
shortened scope list.

### Admin response: error (kind 5)

| Tag | Field | Value |
|---|---|---|
| 1 | error code | `u16`, from the table below |
| 2 | message | UTF-8 text the service wrote |

The error code is stable, so scripts can act on it; the message is for the owner and may change. The service writes
the message itself, and neither the code nor the message ever contains owner input. An unknown error code is an error.

| Code | Name | Meaning |
|---|---|---|
| `1` | `unsupported-version` | the request frame's protocol version is not the service's |
| `2` | `malformed-frame` | the frame broke a rule in this document |
| `3` | `unknown-command` | the command ID is not one the service knows |
| `4` | `unexpected-frame` | a well-formed frame arrived out of turn in the exchange |
| `5` | `not-admin-principal` | the connecting account is not an admin principal; nothing it sent was read |
| `6` | `busy` | the service is already serving as many admin connections as it allows, or another operation holds the lock a command needs, or, for `import`, another import holds the import slot; try again |
| `7` | `config-invalid` | `config approve`: the proposed config is invalid |
| `8` | `declined` | `config approve`, `init`, `import`, `recipient add --recovery`: the owner declined at the confirmation prompt, which for the last three is the recovery key confirmation; `reset`: the typed confirmation does not match, or, with a vault file still there, the initialization state or the vault ID changed after the summary, or a vault ID that could not be read then is known (with none left, it is `nothing-to-reset`, 49) |
| `9` | `approval-denied` | `config approve`, `replace`, `rm`, `recipient remove`, `approver add`, `approver remove`, `login`: owner presence failed: the approval passphrase did not open the approver key, the key it opened is not the asked approver's, or the TPM refused a TPM approver's PIN (the message adds that each wrong PIN counts against the TPM's lockout) |
| `10` | `approval-unavailable` | `config approve`: the service cannot run an approval now; `replace`, `rm`, `recipient remove`, `approver add`, `approver remove`, `login`: owner presence could not be checked, or a `lock` cancelled the change at its passphrase prompt; nothing was written |
| `11` | `approval-failed` | `config approve`: failed after reserving a version, before committing it |
| `12` | `committed-not-active` | `config approve`: committed, or possibly committed, but not active; `replace`, `rm`, `login`: the change committed, but the config check after it left the service Unavailable |
| `13` | `wrong-state` | the command is not allowed in the service's current state; the message names the state. `export` needs Ready and `import` needs Locked |
| `14` | `unlock-denied` | `unlock`: the vault passphrase was wrong. `recovery unlock`: the recovery key could not be shown to open this vault, which damage to a vault file can also cause, or it opens the vault but is not one of its recovery keys |
| `15` | `unlock-failed` | `unlock`, `recovery unlock`: the vault did not open, for a reason other than the passphrase or key, or a recovery unlock's write step failed and the message says which vault passphrase opens the vault now; the service stays Locked |
| `16` | `unlocked-unavailable` | `unlock`, `recovery unlock`: the vault unlocked, but the config check left the service Unavailable; the message names the redacted reason |
| `17` | `already-initialized` | `init`, `import`: the directories already hold a vault, an unfinished reset (the message says to run `reset` again) or files the command did not write; nothing was changed. Raised after the reveal, the message says to discard the recovery key shown |
| `18` | `passphrase-rejected` | `init`, `approver add`, `export`, `import`, `recovery unlock`: a chosen passphrase, or the new TPM approval PIN of `approver add`, broke a rule; the message names the rule, never the input |
| `19` | `init-failed` | `init`: nothing was written, because the initialization state or the service clock could not be read, the config or state directory could not be fsynced before any change (the message says to try again later), the keys could not be generated, or the host unlock flag was set and the service has no host unlock identity to enrol, and the message names the cause; or a write failed, and the message names the step, says to re-run `init`, which first discards an unfinished vault if there is one, and says to discard the recovery key shown. After any failure at step 9, or if the write's task ends without a result, the outcome is unknown, so the message says to keep the key and run `init` again ([Failing after the reveal](vault-initialization.md#failing-after-the-reveal)) |
| `20` | `name-taken` | `add`: the name is already in the manifest, healthy or damaged; `add` never overwrites; `login`: the name holds a record that is damaged or is not an OAuth account record, or was taken after its code was redeemed |
| `21` | `credential-invalid` | `add`, `replace`: the name, an origin or the material breaks its rule, or the record is too large to store (over 64 KiB sealed); `add`: an OAuth client's provider definition breaks a rule; `rm`: the name breaks its rule; `replace`: the record is an OAuth account record that loaded; `login`: the name, a scope or an origin breaks its rule or the client's provider definition; the message names the rule, never a typed byte |
| `22` | `vault-write-failed` | `add`, `replace`, `rm`, `recipient add`, `recipient remove`, `login`: the vault write failed, or a check before it could not be made, as when `replace`, `rm` or a `login` over an account record cannot read the host's account list; `login`: the account record under the name changed during the login, or one appeared before its code was redeemed; `recipient list`, `recipient add`, `recipient remove`, `forget-machine`: the [inventory check](recipients.md#the-inventory-check) could not settle a staged recipient change, or did not finish; `approver add`, `approver remove`: the approval state did not [read back](approval-signers.md#reading-the-approval-state-back) before any prompt, or the approver change failed. When a change may have committed, the message says so |
| `23` | `unknown-credential` | `replace`, `rm`: the manifest holds no credential of that name |
| `24` | `credential-in-use` | `replace`, `rm`: a route of the active config uses the name and would not activate after the change, or the record is an OAuth account record's client record; the message names each route and, for `replace`, why, or the account record; `login`: a route that uses the account record would not activate with the requested origins |
| `25` | `random-source-failed` | `caller-token`: the operating system's random source failed; no token was made; `login`: it failed while making the verifier or the state, before any notice |
| `26` | `list-too-large` | `list`: the credential list does not fit one frame; the message names the count |
| `27` | `memory-unprotected` | `unlock`, `recovery unlock`, `recovery check`, `init`, `import`: a protected install's memory is not locked, so the vault identity is not unwrapped, or for `init` and `import` not generated; the message names the memory-lock limit or the locking error, and the service state is unchanged |
| `28` | `migration-denied` | `export`, `recipient add`: migration authorization was refused: the vault passphrase or TPM approval PIN was wrong, the envelopes it opened are not this vault's, or the authorization expired, was already used or is for another operation; nothing was exported or rewrapped |
| `29` | `migration-unavailable` | `export`, `recipient add`: migration authorization could not be checked: an envelope could not be read or opened for a reason other than the passphrase, the TPM signing helper refused for a reason other than the PIN or a lockout, the random source failed, no source-owner method could be asked, or a `lock` cancelled the command at its authorization prompt (for `export`, also at either export passphrase prompt; for `recipient add --recovery`, also at the recovery key confirmation); nothing was exported or rewrapped |
| `30` | `recovery-key-invalid` | `recovery check`, `recovery unlock`: the text is not an `AGE-SECRET-KEY-1…` recovery key; the message holds nothing typed |
| `31` | `recovery-check-failed` | `recovery check`: the key could not be shown to open this vault, which damage to a vault file can also cause; the message is fixed |
| `32` | `recovery-check-unavailable` | `recovery check`: the vault is not Initialized, the system clock is outside the years 1970 to 9999, a file the check reads could not be read or is malformed, or the check did not finish, so the key was not judged; the message names the cause: for a vault that is not Initialized its initialization state, and for a file the file and error kind |
| `33` | `migration-rate-limited` | `export`, `recipient add`: too many wrong vault passphrases in a row; the [attempt limit](migration-authorization.md#passphrase-attempt-limit) refused the attempt before any prompt, and the message gives the whole seconds to wait; nothing was exported or rewrapped |
| `34` | `unlock-rate-limited` | `unlock`: too many wrong vault passphrases, here or in migration authorization, so no prompt was sent. `recovery unlock`: too many recovery keys in a row could not be shown to open this vault, under the [recovery key attempt limit](recovery-unlock.md#attempt-limit). The message gives the seconds to wait, and the service stays Locked |
| `35` | `recipient-invalid` | `recipient add`, `recipient remove`, `forget-machine`: the key is not an `age1…` X25519 recipient key, or the label of `recipient add` breaks its rule; the message names the rule ([recipients.md](recipients.md#error-codes)) |
| `36` | `recipient-enrolled` | `recipient add`: the key is already enrolled; nothing was changed |
| `37` | `unknown-recipient` | `recipient remove`: no enrolled recipient has this key; nothing was changed |
| `38` | `recipient-set-invalid` | `recipient add`, `recipient remove`, `recovery unlock`: the set after the change would break the independence rule or hold more than 64 recipients; the message names which part; nothing was changed |
| `39` | `recipient-inventory-damaged` | `recipient list`, `recipient add`, `recipient remove`, `forget-machine`, `recovery unlock`: the inventory check found the recipient inventory missing or damaged; the message names the damage and nothing was changed ([recipients.md](recipients.md#error-codes)) |
| `40` | `approver-invalid` | `approver add`: the label breaks its rule; `approver remove`: the ID is not a version 4 UUID; the message names the rule ([approval-signers.md](approval-signers.md#error-codes)) |
| `41` | `unknown-approver` | `approver remove`: no pinned approver has this ID; nothing was changed |
| `42` | `approver-set-invalid` | `approver add`: 16 approvers are already pinned; `approver remove`: it is the last approver; `export`: no `software` approver is pinned; nothing was changed |
| `43` | `approver-in-use` | `approver remove`: this approver signed the active approval; the message says to approve the config with another approver first; nothing was changed |
| `44` | `approver-kind-unavailable` | `approver add`: this install does not offer that signer kind (`tpm` needs the `Protected` or `Container` profile and the helper's socket, `hardware` is not built yet), or cannot make that kind of signer now because the TPM signing helper refused, could not be reached or returned an unusable key; the message names the helper's status or what else went wrong (a lockout is `tpm-locked-out`, 51); nothing was changed |
| `45` | `export-failed` | `export`: the snapshot checks found damage before any prompt; or the snapshot or the transfer failed after the authorization was consumed, a transfer deadline passed, or a `lock` cancelled it between frames; the message names the step and, for a file, its name and the error kind; no bundle was completed ([migration-bundle.md](migration-bundle.md#error-codes)) |
| `46` | `bundle-invalid` | `import`: the bytes are not a migration bundle this version reads, exceed `MAX_BUNDLE_LEN`, or fail a check with the vault identity; the message names the rule or check, never a byte of the bundle; nothing was written |
| `47` | `import-denied` | `import`: the export passphrase does not open the exported identity envelope; nothing was written |
| `48` | `import-failed` | `import`: nothing was written, because the initialization state or the service clock could not be read, the config or state directory could not be fsynced before any change (the message says to try again later), the check of the bundle did not finish, or the host unlock flag was set and the service has no host unlock identity to enrol (raised before any prompt), and the message names the cause; or a write failed, and the message names the step and says to run `import` again, which first discards an unfinished vault if there is one, and to discard the recovery key shown. After any failure at step 10, or if the write's task ends without a result, the outcome is unknown, so the message says to keep the key and run `import` again ([Failing after the reveal](vault-initialization.md#failing-after-the-reveal)) |
| `49` | `nothing-to-reset` | `reset`: no vault file is in the state directory; the message says what to run next ([reset.md](reset.md#result)) |
| `50` | `reset-failed` | `reset`: the directories could not be read, or the vault ID could not be read and the path cannot stand in for it, or the state directory's path is not UTF-8, so nothing was removed; or the discard's checks, the fsync of the config or state directory before `reset.unfinished` is written (the message says to try again later), writing it or a removal failed, and the message gives the cause, which names the file when it is about one, and says whether the vault is unchanged or the next `reset` resumes; or the task ended without a result, and the message says that the next `reset` resumes. At `begin` or with no result, over an Initialized vault whose owner-lock file write failed or could not be confirmed, the message ends by saying that a restart may open the vault through host unlock ([reset.md](reset.md#result)) |
| `51` | `tpm-locked-out` | `config approve`, `replace`, `rm`, `recipient remove`, `approver add`, `approver remove`, `login`, `export`, `recipient add`: the TPM is in dictionary-attack lockout, or the [lockout reserve](tpm-approval-signer.md#lockout-reserve) withheld the try; the message gives the whole seconds to wait; nothing was reserved, signed or changed |
| `52` | `machine-not-forgotten` | `forget-machine`: the key is still a recipient of the vault; the message names its role and says to run `recipient remove` with the same key; the inventory check may first have finished or discarded a staged recipient change, and nothing else was changed ([forget-machine.md](forget-machine.md#what-it-checks)) |
| `53` | `not-implemented` | the service decodes the command but this build does not carry it out; answered before any check, notice or prompt; nothing was changed. No command answers it now that `login` is carried out |
| `54` | `client-invalid` | `login`: the client name breaks its rule; or the client record does not exist, is damaged, is not an OAuth client record, could not be read, or changed before the code was redeemed or before the write; the message says which |
| `55` | `address-invalid` | `login`: the pasted address does not parse, is not at the redirect, or lacks exactly one `state` and one `code`; the message names the rule, never the address |
| `56` | `state-mismatch` | `login`: the pasted address's `state` is not the one the service made; there is no second try |
| `57` | `consent-refused` | `login`: the pasted address carries an `error`; the message is fixed and never repeats the pasted value, which is owner input |
| `58` | `provider-request-failed` | `login`: the token request or the account request was not sent, failed or was refused, or the token response did not parse, has no refresh token or breaks an account record's rule; the message names the request (token or account) and the HTTP status, error kind or rule, never a response byte. A refusal with `invalid_grant` or `bad_refresh_token` names that code in fixed text the service picks, which is not a response byte; any other code is left out |
| `59` | `account-unverified` | `login`: the `id_token` is missing or does not verify an account, or the account response did not parse or does not verify one; or the wall clock could not be read to check an `id_token`'s expiry ([oauth.md](oauth.md#login) step 5) |
| `60` | `account-mismatch` | `login`: the verified display name is not the requested account, ignoring ASCII case |
| `61` | `scopes-missing` | `login`: the provider granted fewer scopes than requested; the message names the missing ones |
| `62` | `account-taken` | `login`: another account record holds the verified account with the same client |

Codes 54 to 62 are `login`'s, one for each way the exchange ends in [oauth.md](oauth.md#failures). No record changes
when one is answered; whether a new grant is revoked is [oauth.md](oauth.md#login) step 7's rule.

The migration codes 28, 29 and 33 are raised by the migration authorization step that `export` and `recipient add`
share ([migration-authorization.md](migration-authorization.md#error-codes)). Codes 45 to 48 are the migration bundle's
([migration-bundle.md](migration-bundle.md#error-codes)).

## Versions

This document specifies protocol version 2, the only version the codec reads or writes. A frame of any other version,
version 1 included, is refused before its kind or length is read. The CLI and the service are one binary, so neither
reads an older version: the owner runs the same release of both.

**Version 1** is what every tagged alpha speaks, from the first tagged version, 0.2.0-alpha (tag `v0.2-alpha`; the
first GitHub release is 0.4.0-alpha), to 0.6.0-alpha (tag `v0.6.0-alpha`, the last release). Commands, tags and error
codes joined version 1 between those versions without a version change, so their version 1 frames differ, and a CLI
and a service from two of them can fail on a frame one side does not know instead of reporting a version mismatch.

**Version 2** is version 1 as 0.6.0-alpha speaks it, with what joined after that release:

- `add` (command 8): kind `3`, oauth_client, and tag 5, the provider definition, which every `add` request carries,
  empty for kinds `1` and `2`;
- `login` (command 23), its result, and error codes 53 to 62;
- `recovery unlock` (command 24) and its result;
- credential standings `4` to `9`, in `status`'s credential list and in `list`, and `list`'s kinds `3` and `4` with
  their client and account details;
- `status` tag 20, the open listener list;
- the retirement of `status` tag 8's value `3`, memory protection unsupported.

0.7.0-alpha has not been released: as of 2026-12-02 there is no `v0.7.0-alpha` tag and no GitHub release. It is the
next release and the first to speak version 2.

**When the version changes.** A change to the wire format after a release raises the version once, before the next
release. Changes between two releases join the unreleased version. So every change to the wire format until the next
release joins version 2, and the first one after that release starts version 3. A change to the wire format is any
frame kind, command, tag, value or error code that is added, removed or given another encoding or meaning. The owner
decided to raise the version on 2026-12-02, superseding
[config-approval.md open question 11](config-approval.md#open-questions).

Only the service sends responses, so the version rule is asymmetric:

- **The service** answers a frame with an unsupported version with one `unsupported-version` error response, encoded
  at its own version, and closes. A CLI of another version, older or newer, reads the header of that response first
  and tells the owner which version the service speaks.
- **The CLI** that receives a frame with an unsupported version reports the mismatch, naming both versions, and
  closes.

## Errors

Decoding errors are typed (`FrameError`). They name protocol numbers, such as a version, frame kind, tag or command
ID, and never contain body bytes, so no error can carry owner input into a log or a response message.

## Admin socket

The service serves the admin protocol on `admin.sock` in its runtime directory (spec [§5](iron-vault-specification.md#5-service-and-cli-separation-of-concerns), [§7](iron-vault-specification.md#7-caller-authentication-and-listeners)).

**Binding.** A leftover file at the path is removed only when `lstat` shows a socket owned by the service account;
a regular file, a symlink, or a socket another account owns stops startup with an error naming the path. The service
creates the socket and binds it, sets the path's mode to `0600` while the socket is not yet listening, and only then
listens. The kernel refuses a connection to a socket that is not listening, so the socket is never connectable at the
mode it was created with. The process umask is never changed: it is process-wide and would race with other threads.
The result is checked with `lstat`: a socket owned by the service account with mode `0600`, or startup fails.

**One exchange per connection**, in this order:

1. Over the connection cap (4 open exchanges), the service answers `busy` and closes.
2. The service reads the peer identity the kernel recorded at connect and checks it against the admin principals
   before reading a single byte. A refused peer gets one `not-admin-principal` error response and the connection
   closes; the refusal is logged at WARN with the peer's uid and pid.
3. It reads one admin request within the request deadline of 30 seconds. A connection that sends no complete frame
   in time, or closes first, is closed without a response.
4. It dispatches the request to the handler registered for its command, with the admin principal and the exchange,
   through which the handler sends prompts. A frame that does not decode gets the error response its fault maps to
   (`unsupported-version`, `unknown-command`, or `malformed-frame`); a well-formed frame of another kind gets
   `unexpected-frame`.
5. It writes the admin response and closes.

**Prompts.** A handler asks the owner for a value with `Exchange::prompt`. The service writes the prompt within the
request deadline, then waits for the owner input under the prompt deadline of 5 minutes, longer than the request
deadline because a person is typing. A prompt that gets no owner input cancels the command: `prompt` returns an
`ExchangeError`, and the handler returns it, typically with `?`, before it changes anything. How the exchange ends
depends on why:

| What happened at the prompt | The exchange ends |
|---|---|
| The CLI closed, the connection failed, or the prompt deadline passed | closed without a response, as when no admin request arrives |
| The answer does not decode | with the error response its fault maps to, as for a request |
| The answer is a well-formed frame other than owner input | with `unexpected-frame` |

Each cancellation is logged at WARN with the command's name and the reason, which never holds a frame body.

The log names the accepted principal's uid and the command at INFO, and never a frame body. The buffer the service
reads frames into is allocated once at the largest frame size, clears itself on drop, and is cleared after each frame,
because it holds owner input before decoding.

**Shutdown.** On SIGTERM or SIGINT the service stops accepting, gives open exchanges up to 5 seconds to finish,
abandons any still open, and removes the socket file. Once the socket is listening, the service removes the file on
every exit, an early error included, but only while `lstat` still shows the device and inode it bound, so a file
someone else has since put at the path is left alone. A socket that fails the check or `listen` while binding stays at
the path, never connectable, until the next start replaces it as stale.

## CLI client

The CLI (`iron-vault`, module `cli`) runs one exchange per command over a blocking Unix stream. It connects to
`admin.sock` in its deployment profile's runtime directory, or to the path `--admin-socket` names, such as a socket
forwarded over SSH; the service judges whoever arrives either way.

A refused or `busy` connection is answered and closed without the service reading the request, so the CLI's write
may fail with a reset or broken pipe while the answer is already waiting. The CLI always reads for the admin response
and reports a failed write only when no response arrives. It reads no more bytes than the decoder asks for, so a reset
after the last frame does not hide it. This holds for `import` too: the CLI sends the bundle data frames right after
the request, so a service that refuses at its first check answers and closes while the CLI is still sending, and the
CLI reports the service's error, not the broken pipe. A bundle source or sink that fails (a file that cannot be read or
written) ends the exchange with that error instead, since no response can make it succeed.

`export` writes each bundle data frame's bytes to a sink as it arrives, and `import` reads its source in 65 536-byte
pieces, so the CLI never holds a whole bundle in memory. `Bundle::received()` tells the caller how many bytes arrived
and whether the empty frame did; `export` checks both against the result's byte count before it keeps the bundle. The
60-second socket timeout below is unchanged: a bundle moves in frames, each a socket call, and the service's
[transfer deadline](#bundle-data-kind-9) bounds the whole transfer.

| Exit code | Meaning |
|---|---|
| `0` | the command succeeded |
| `1` | the service answered with an error response; `config check`: the config is not valid |
| `2` | usage error |
| `3` | no admin response: no socket or nothing listening, permission denied, the exchange failed or timed out, a prompt got no value, or a reveal could not be shown on a terminal; `init`, `import`, `recipient add --recovery` and `reset` also exit `3`, before they connect, when `/dev/tty` cannot be opened, and `reset` when stdin is not a terminal; `export` also exits `3` when the bundle it received is incomplete or cannot be kept, and `caller-token` when it cannot write the token to stdout |
| `4` | `status`: the service answered, and it is not Ready; `list`: the service answered, and no vault is open |
| `128 + n` | signal `n` after the CLI opened its owner console: `129` for SIGHUP, `130` for SIGINT, `131` for SIGQUIT, `143` for SIGTERM |

A `not-admin-principal` response or a permission-denied connect tells the owner that a protected install needs `sudo`.
Diagnostics name the socket path, the error code and the service's message, never the request's arguments.

**Timeout.** Each read and write on the admin socket gives up after 60 seconds, so a wedged service or a stalled
forwarded socket ends the command with exit code 3 instead of hanging it. The timeout bounds socket calls only. While
the owner types, the CLI is reading the terminal or stdin, not the socket, so time at a prompt never counts against it;
the service's prompt deadline bounds that wait on the other side. 60 seconds is longer than the request deadline,
within which the service writes every prompt and response once it starts writing. It does not bound the handler's own
work after an owner input arrives: that time, until the next frame, counts against the client's 60 seconds. Because
the timeout is per socket call, every frame restarts it: a command whose steps after a prompt can be slow sends a
notice before each one, and that notice is its progress frame. `login` does so before it redeems the code, so the
token request, the account request and the write each start a fresh 60 seconds.

**Hardening.** Before connecting, a client command disables core dumps: `RLIMIT_CORE` 0, and `PR_SET_DUMPABLE` 0,
which also keeps other processes of the same account from attaching with `ptrace` and reading what the owner typed. A
failure is reported on stderr as a warning and the command goes on, because it would hold only what the owner is about
to type. The CLI does not lock memory: it holds a value only until the value is sent, and `mlockall` with future
mappings would make its allocations fail under a finite `RLIMIT_MEMLOCK`.

### config approve

`iron-vault config approve <file>` reads the file and sends its bytes. The file is required, and `-` is not accepted:
when stdin is not a terminal, it carries the owner's answers to the prompts, so it cannot also carry the config. The
config is not a secret, but the CLI never echoes its bytes in a diagnostic. A file longer than `MAX_CONFIG_LEN` is
refused before anything is sent, with exit code 2. The CLI never computes a summary or a digest of its own: it shows
the service's notices and result. File-only input is a default that conflicts with K-128's spec, which reads stdin
when no file is given ([open question 12](config-approval.md#open-questions)).

### status

`iron-vault status` prints one field per line, in this order, to stdout: `service`, `reason` (only when Unavailable),
`profile`, `vault` (`locked`, `unlocked`, `not initialized (run iron-vault init)` or `initialization unfinished (run
iron-vault init again)`, `import unfinished (run iron-vault import again)` or `reset unfinished (run iron-vault reset again)`), `vault id`, `approval committed`, `approval highest reserved`, `memory protection`,
`host unlock` (`host unlock: <label>`, only when tag 18 is non-empty), `recovery last checked` (in the [forms recovery.md gives](recovery.md#status)), then one `credential <name>` line per
credential (or `credentials` alone when there are none or they are unknown), then one `route <name>: unavailable
(pinned CA unavailable)` line per route fault, then one `listener <name>: <URL>` line per open listener (or `listeners:
none open`), then `Listeners not open:` with one line per listener failure, only when there are any. The URL is
`http://<address>` for kind `1`, `https://<address>` for kind `2`, and `unix:<path>` for kind `3` with control and
non-ASCII characters in the path escaped, so a path cannot add a line. It is `address unknown` when the bound endpoint
is empty. A value sealed behind a locked vault prints as `unknown while the vault
is locked`. Under the development profile the profile line is exactly `profile: development — no isolation from
malware running as <user>`, with the user the CLI runs as: in development the service account, the admin principal and
the invoking user are the same account. Under the container profile the line is `profile: container`. The output is a function of the report, so two runs on the same state are
byte-identical. It exits `0` when the service is Ready and `4` for any other state.

### list

`iron-vault list` prints one line per credential to stdout, in credential-name order: `<name>  <kind>  <host:port,...>
<standing>`, the fields separated by two spaces. The standing is `healthy`, `damaged (<damage>)`, `needs login
(<cause>)` or `unusable (<cause>)`; a needs-login cause is `refused` or `uncertain`, an unusable cause `client missing`,
`client damaged`, `not a client record` or `origin outside resource hosts`. A damaged record prints `unknown` for its
kind and hosts. An OAuth client record's kind names its token endpoint's host and rotation: `oauth_client (token
<host>, rotation <never|always>)`. An OAuth account record's kind names its client record, verified account and granted
scopes: `oauth_refresh (client <name>, account "<display name>", issuer "<issuer>", scopes <scope> ...)`, with `client
unknown` when the manifest lists no such record and `scopes none` when none was granted. The display name and issuer
are provider text, so they are quoted, with quotes, backslashes, control and non-ASCII characters escaped as Rust's
`escape_default` does: a crafted name cannot pass for another field or line. With no open vault it prints `credentials:
unknown while the vault is locked` and exits `4`; an open vault with no credentials prints nothing and exits `0`. The
output is a function of the service's list, so two runs on the same state are byte-identical.

### unlock

`iron-vault unlock` takes no argument: the passphrase is the answer to the service's secret prompt, read from the
terminal with echo off or as the next line of stdin. On success it prints `the vault is unlocked: the service is
Ready` to stdout. Otherwise it prints the service's error to stderr, which for an Unavailable service names the
redacted reason, and exits with code 1.

`iron-vault unlock --recovery` sends [`recovery unlock`](#recovery-unlock) instead: it answers the `Recovery key`
prompt and the two new vault passphrase prompts the same way, and on success prints `the vault is unlocked with the
recovery key and has a new vault passphrase: the service is Ready`
([recovery-unlock.md](recovery-unlock.md#cli-and-protocol)).

### init

`iron-vault init` takes one option, `--host-unlock`, which a `dev-mode` build does not accept (its parser
reports an unexpected argument) and which sets the request's host unlock flag. The passphrases are answers to the
service's secret prompts, read as for any prompt, and the recovery key arrives in a reveal. Before it sends the request it checks that it can open `/dev/tty`,
and without a controlling terminal it reports that on stderr and exits with code 3, so the service never generates a
key for a CLI that will refuse to show it. If the command ends after the reveal without a service answer (Ctrl-C, a
closed terminal, a signal, a dropped or timed-out connection), the CLI says on stderr, before it exits, what to do
with the key, because the service cannot say so over a closed connection; after SIGHUP it also logs it
([Owner input](#owner-input)). It says the same on stderr after an answer that does not fit the request. It tracks
whether it has sent `yes`:

- **Before `yes`:** the service writes nothing, so the recovery key shown opens nothing and is to be discarded.
- **After `yes`:** no prompt remains, so a step 5 that has started runs on, and the outcome is unknown. The CLI says to
  keep the key and run `iron-vault init` again.
  [Failing after the reveal](vault-initialization.md#failing-after-the-reveal) says what each answer means for the key.
  The owner can confirm it with [`iron-vault recovery check`](#recovery-check-1) in Locked or Ready.

On success it prints `initialized vault <vault ID>: approval version 1 committed`, `recipients: <role names>` (such as
`operational, recovery, host-unlock`; kinds, never keys) and `run iron-vault unlock to start serving` to stdout; the
recovery key never goes there. Otherwise it prints the service's error to stderr and exits with code 1.

### reset

`iron-vault reset` takes no argument. Its confirmation must be typed at a terminal ([reset.md](reset.md#typed-at-a-terminal)),
so before it connects it checks that stdin is a terminal and that `/dev/tty` opens. If either check fails it names the
failed check on stderr and exits with code 3 without connecting, so the service takes no lock and records nothing;
`yes | iron-vault reset`, a heredoc, `< /dev/null` and a cron job are all refused this way. The service's summary is shown
as notices and the confirmation is read from `/dev/tty` with echo on. On success it prints `reset: discarded vault <vault ID>;
<n> files removed` (`the vault files` when the confirmation was the path), one line for each foreign file left, and
`next: run iron-vault init` to stdout, and warns on stderr when the vault identity was not confirmed cleared or
`reset.unfinished` may come back. A service error goes to stderr with exit code 1.

### caller-token

`iron-vault caller-token` takes no argument. On success it writes exactly the token and a newline to stdout, so
`iron-vault caller-token > token` captures the token alone. It writes the line through a duplicate of fd 1, never
through `io::Stdout`, whose buffer is never cleared. To stderr it writes `token_hash = "blake2b:<64 hex>"`, computed
before the token is consumed so the hash always matches the token printed, then a note: the token is shown once and
the service keeps no copy; put the line on the caller's `[callers.<name>]` table and run `iron-vault config approve
<file>`; the token works only once that config is approved and active, and the caller's old token, if any, keeps
working until then. A service error goes to stderr with exit code 1. No diagnostic names a token byte.

### add

`iron-vault add <name> --origin <ORIGIN>... [--kind static|basic]` sends the name, the kind (static by default) and
one to 32 origins. Each origin is `host`, `host:port`, `[v6]` or `[v6]:port`; the port defaults to 443. The CLI parses
each one with the policy's origin rule before connecting and sends the canonical host: a scheme (`https://…`), a path,
an invalid host or port, or more than 32 origins is a usage error, exit code 2, whose message names the rule and never
the value. The secret is the answer to the service's prompts, read from the terminal with echo off or from stdin. On
success it prints `added <name> (<kind>) as record <uuid>` to stdout; a service error goes to stderr with exit code 1.

`iron-vault add <name> --kind oauth-client --provider <PROVIDER>` enrols an OAuth client record
([oauth.md § Client enrollment](oauth.md#client-enrollment)). `PROVIDER` is a file path when it contains a `/` or ends
in `.toml`, and otherwise the name of a shipped definition, `google` or `github-app`; an unknown name is a usage error
that lists the shipped names and does not echo the value. The CLI reads a file whole, refusing one that is unreadable,
empty, not UTF-8 or over 16384 bytes with exit code 2, and sends the text; it never parses the definition, which is
the service's to judge. `--origin` with this kind, and `--provider` with the others, are usage errors. The service's
notice shows what the record will seal; the client ID is then read with echo on and the client secret with echo off,
or as the next two lines of stdin. On success it prints `added <name> (oauth_client) as record <uuid>`.

### replace

`iron-vault replace <name> --origin <ORIGIN>... [--kind static|basic]` sends the name, the kind (static by default)
and the origins, parsed and refused exactly as for `add`. The approval passphrase and the secret are answers to the
service's prompts, passphrase first. When stdin is not a terminal, its first line is therefore the approval
passphrase and the next lines the secret. On success it prints `replaced <name> (<kind>) as record <uuid>` to stdout;
a service error goes to stderr with exit code 1.

### rm

`iron-vault rm <name>` sends the name. The approval passphrase is the answer to the service's prompt. On success it
prints `removed <name>` to stdout; a service error goes to stderr with exit code 1, and for `credential-in-use` the
message names the routes to remove from the config first. Removing an OAuth account record revokes its grant once the
removal settles in Ready ([oauth.md § Removal](oauth.md#removal)): the service's notices say whether it was revoked, or
tell the owner to revoke it at the provider, and a failed revocation still ends in success.

### recipient remove

`iron-vault recipient remove <age1…>` sends the key. The approval passphrase is the answer to the service's prompt. The
service's notices show the summary before the prompt and, once the removal commits, say that removing a recipient
protects future copies of `identity.age` only. On success nothing goes to stdout; a service error goes to stderr with
exit code 1.

### approver list

`iron-vault approver list` takes no argument and needs no owner input. It prints one line per approver to stdout, in the
order the result gives, and exits `0`; the line format is in [approval-signers.md](approval-signers.md#approver-list).
Two runs against an unchanged vault print the same bytes. A service error goes to stderr with exit code 1: `wrong-state`
outside Ready, `busy` while another operation holds the service-wide lock.

### approver add

`iron-vault approver add --label <text> [--kind software|tpm|hardware]` sends the kind, `software` by default, and the
label. The service's notices show the summary; the answers to its prompts are an approver's passphrase, then the new
approval passphrase twice. On success the new approver ID and a newline go to stdout and nothing else, so a script can
capture it; a service error goes to stderr with exit code 1.

### approver remove

`iron-vault approver remove <approver ID>` sends the ID, which `approver list` prints, as 16 bytes. An argument that is not a
UUID is a usage error in the CLI; a UUID that is not version 4 is the service's `approver-invalid`. The service's notices
show the summary; the answer to its prompt is any pinned approver's passphrase, the removed approver's included. On
success nothing goes to stdout; a service error goes to stderr with exit code 1.

### recovery check

`iron-vault recovery check` takes no argument: the recovery key is the answer to the service's secret prompt, read
from the terminal with echo off or as the next line of stdin, so `pass show iron-vault-recovery | sudo iron-vault
recovery check` works. On success it prints `the recovery key opens vault <vault ID>: checked <YYYY-MM-DDTHH:MM:SSZ>`
to stdout and exits `0`; when the result says the check was not recorded, it also warns on stderr that the check
passed but was not recorded, so recovery reminders still count from the last recorded check; the exit code is still `0`,
because the key was proved. A service error goes to stderr with exit code 1. Like every client command, it disables core
dumps first, because the key passes through its memory.

### forget-machine

`iron-vault forget-machine <age1…>` sends the key and needs no owner input. When the key is not a recipient it prints to
stdout the key, the independence line (`independence rule: holds`, or `independence rule: BROKEN (<part>)`), the
`recovery last checked:` line `status` prints, and then the fixed [guidance](forget-machine.md#the-guidance); each warning
goes to stderr as `iron-vault: warning: …`, before anything is printed to stdout, and does not change the exit code `0`. `machine-not-forgotten` and every other
service error go to stderr with exit code 1. Two runs against an unchanged vault and clock print the same bytes.

### login

`iron-vault login <name> --client <client> [--scope <SCOPE>...] --origin <ORIGIN>... --account <account>` sends the
name, the client record's name, the scopes, the origins and the account. Each scope is 1 to 255 bytes of text, and at
most 64 are sent; each origin is parsed as for `add`, one to 32 of them. Either bound broken is a usage error, exit
code 2, whose message never repeats the value. The CLI shows the consent URL notice, reads the pasted address as one
line with echo on, shows each progress notice, and answers the owner presence prompt when the service asks. On success
it prints `signed in <name> as <display name> (<issuer>): <outcome>` and `granted scopes: <scope> ...` (or
`none reported`) to stdout, with control characters dropped from the provider's text; a service error goes to stderr
with exit code 1.

### Owner input

The CLI collects each prompted value from its **owner console**, opened at the first prompt, notice or reveal, so a
command the service never prompts for touches neither the terminal nor stdin. No argument ever carries a value
([§5](iron-vault-specification.md#5-service-and-cli-separation-of-concerns),
[§16](iron-vault-specification.md#16-administration-recovery-and-migration)).

- **Stdin is a terminal:** the CLI opens `/dev/tty`, writes the label to it followed by `: `, and reads one line from
  it. For a secret prompt it turns echo off for the read with `tcsetattr`: `ECHO` off and `ECHONL` on, so the owner's
  Enter still moves to a new line, applied with `TCSAFLUSH` so anything typed before the prompt is discarded. A guard
  restores the saved settings on every path out of the read, errors included. If echo cannot be turned off, nothing
  is read and the command is cancelled.
- **A switchable prompt at a terminal:** the CLI writes the label followed by ` (Ctrl-Y to try another way): ` and
  reads with echo off, as for a secret, and with `c_cc[VEOL]` set to Ctrl-Y (`0x19`), in the same `tcsetattr`; the
  same guard, and the signal watcher, restore both. In canonical mode `VEOL` ends a line as Enter does. A line that
  ends in `0x19` asks to switch: the CLI clears what was typed before it, writes a newline and sends a
  [switch frame](#switch-kind-8). Any other line is owner input. A value holding `0x19` cannot be typed here as a
  plain key; it can be piped ([approval-signers.md](approval-signers.md#switching)).
- **Signals:** when the console opens, in either mode and before its first read or reveal, the CLI registers handlers
  for SIGINT, SIGQUIT, SIGTERM and SIGHUP. On any of them a watcher thread restores the terminal's saved settings if
  echo is off, writes to stderr any advice the command set (`init`'s, below), and exits with status 128 plus the
  signal number. Turning echo off and the watcher's restore are serialised, and the watcher holds off further prompts
  until the process exits, so a signal never leaves echo off. SIGHUP usually means the terminal has closed, and
  stderr may have closed with it, so on SIGHUP the watcher also sends the advice to the system log (`/dev/log`,
  facility user, severity warning), before stderr, since a stalled stderr pipe would block the write. That is best
  effort: without a logger the line is lost. The advice is the command's fixed text and never holds a secret.
- **The terminal's line limit:** in canonical mode Linux keeps at most 4095 bytes of a line and silently discards the
  rest up to the newline, so a longer pasted value would arrive cut short. The CLI refuses a terminal line of 4095
  bytes or more, counted with its line ending, as possibly cut short, without sending or showing it, and says to pipe
  longer values through stdin. A value typed at the terminal is therefore at most 4093 bytes.
- **Stdin is not a terminal:** each value is the next line of stdin, so `pass show fx | sudo iron-vault add fx` works
  from an interactive shell as well as from a script, and several prompts read consecutive lines. The label goes to
  stderr, and only when stderr is a terminal; it never goes to stdout. Piped input never switches: a switchable prompt shows its
  label alone and takes the next line as owner input.
- **A reveal** is written to the controlling terminal, `/dev/tty`, whether or not stdin is a terminal, and nowhere
  else: never to stdout, and never to stderr, which a script may capture. When there is no controlling terminal, the
  CLI shows nothing, reports on stderr that the value can only be shown on a terminal, and cancels the command with
  exit code 3, so the service writes nothing more ([open question 5](vault-initialization.md#open-questions)). `init`,
  `import` and `recipient add --recovery` check for the terminal before they send their requests, so this is their
  backstop, not their first check.

The label is the service's text with control characters removed, so a label cannot move the cursor or reprogram the
terminal. A notice's text has every control character except `\n` removed, for the same reason. It is written to
`/dev/tty` when stdin is a terminal, and otherwise to stderr, whether or not stderr is a terminal, so a scripted
approval still records the summary it approved. It never goes to stdout. Every line follows the same rules:

- Exactly one trailing `\n` is stripped, and one `\r` before it. A last line without `\n` is still a value; an empty
  line is an empty value.
- Input that ends before any byte is no value. A value longer than the 64 KiB body bound is refused without being sent
  or shown; the CLI stops reading at the first byte past the bound. A terminal line has the tighter limit above.
- A refused or missing value cancels the command: the CLI reports why on stderr, naming no typed byte, and closes the
  connection, so the service cancels too. The CLI exits with code 3.

**Where the CLI's copies live.** Bytes are read one at a time, straight into a buffer that clears itself on drop
(`Zeroizing<Vec<u8>>`), sized once for the longest line so it never reallocates and leaves a copy behind; reading one
byte at a time also means nothing after the line is consumed. Stdin is read through a duplicate of its descriptor,
never through `io::Stdin`, whose buffer is never cleared. The buffer becomes the `OwnerInput`, which is encoded into a
second clearing buffer sized for the frame. Both are dropped, and so cleared, as soon as the frame is written. The
value never passes through `String`, formatting, `Debug` or a log call, and no CLI error names a byte of it.
