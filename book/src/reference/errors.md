# Errors

Iron Vault refuses things in two places, and each has its own vocabulary:

- **Admin commands** (`init`, `unlock`, `config approve`, `add` and the rest) talk to the service over the admin
  socket. A refused command ends with an **error code**: a stable number and name that scripts can act on, and a
  message for you that may change between releases.
- **Proxied requests** get an **HTTP status** with a short fixed body. The audit log records the same request with a
  `reason` that says exactly which check refused it.

Terms follow the [glossary](../glossary.md). The [audit log reference](audit-log.md) lists every log field, and the
[service states](states.md) page explains Locked, Checking, Ready and Unavailable, which many of these errors name.

## Admin error codes

The CLI prints a refused command as one line on stderr and exits with status `1`:

```text
iron-vault: the service answered error 13 (wrong-state): ...
```

The number and the name are fixed; the text after them is the service's message. A message never repeats a secret or
passphrase you typed, so it is safe to paste into a ticket, though it may name routes, credentials and hosts. For
three codes the CLI adds a line saying what to do: `not-admin-principal`, `unsupported-version` and
`memory-unprotected`.

The other exit statuses are `0` for success, `2` for a usage error caught before anything was sent, and `3` when no
usable answer came back (the service is not running, this account may not connect, the exchange failed, a prompt got no
value, or a secret value the service sent could not be shown on a terminal). `init`, `import`,
`recipient add --recovery` and `reset` also exit `3`, before they connect, when `/dev/tty` cannot be opened, and `reset`
when stdin is not a terminal. `export` also exits `3` when the bundle it received is incomplete or cannot be kept, and
`caller-token` when it cannot write the token to stdout. `status` exits `4` when it found the service in a state other
than Ready, and `list` when it found no vault open.

`config check` never reaches the service, so it has no error codes. It exits `0` for a config that parses and validates,
`1` for one that does not (stderr locates a parse fault, or lists all others), and `2` when the file cannot be read or is
longer than 61440 bytes. A config that passes can still be refused by `config approve` with `config-invalid`, because
only the service can check the credentials, accounts and upstream settings.

### Protocol and connection

These can happen on any command.

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `1` | `unsupported-version` | The CLI and the service speak different admin protocol versions. | Install the same release of the CLI and the service. In a protected install both are `/usr/bin/iron-vault`, so this means a service still running the old binary: restart it. |
| `2` | `malformed-frame` | A message on the admin socket broke the protocol's rules. | This is a bug, or something other than the `iron-vault` CLI is talking to the socket. Report it with the command you ran. |
| `3` | `unknown-command` | The service does not know the command. | The CLI is newer than the service. Restart the service on the new binary. |
| `4` | `unexpected-frame` | A message arrived out of turn in the exchange. | As for `malformed-frame`. |
| `5` | `not-admin-principal` | The account you ran the command as may not use the admin socket. Nothing it sent was read. | In a protected install, run the command with `sudo`: only root is an admin principal. In a container, that is root on the host: run `sudo iron-vault …` on the host, against the bind-mounted admin socket. A plain `docker exec` arrives as the service's own uid and is refused. In development, run it as the account that runs `iron-vault serve`. |
| `6` | `busy` | The service is already serving as many admin connections as it allows, or another command holds the lock this one needs. | Wait for the other command to finish, then try again. |
| `13` | `wrong-state` | The command is not allowed in the service's current state. The message names the state. | See [which commands run in which state](states.md#admin-commands-by-state). For example, `unlock` needs Locked, `add` needs Ready, and `init` needs Locked with no vault. |

### `init`

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `8` | `declined` | You did not type `yes` when asked to confirm you saved the recovery key. Nothing was written. | Run `init` again when you are ready to store the key. |
| `17` | `already-initialized` | The directories already hold a vault, an unfinished reset or files `init` did not write. Nothing was changed. | `init` never overwrites a vault. If you meant to start over, see [Start over in development mode](../cookbook/start-over.md). After an unfinished reset, run `iron-vault reset` again first. If this run had already shown a recovery key, discard that key: it opens nothing. If you kept a key from an earlier run, see [Recovery key after a failed `init` or `import`](#recovery-key-after-a-failed-init-or-import). |
| `18` | `passphrase-rejected` | A passphrase broke a rule: it is under 12 characters, the two copies differ, or the vault and approval passphrases are the same. The message names the rule. | Choose a passphrase that meets the rule. |
| `19` | `init-failed` | A write failed, and the message names the step; or the write ended without a result. Or nothing was written, and the message names the cause: the initialization state or the service clock could not be read, the config or state directory could not be synced before any change (try again later), the keys could not be generated, or `--host-unlock` was given and the service has no host unlock identity to enrol. | If a recovery key was shown, first see [Recovery key after a failed `init` or `import`](#recovery-key-after-a-failed-init-or-import). Then fix the cause the message names and run `init` again. It discards an unfinished vault first, if there is one. If it answers `already-initialized`, nothing was changed. |
| `27` | `memory-unprotected` | A protected or container install's memory is not locked against swap, so `init` would put the new keys and passphrases in swappable memory. Nothing was written, and no prompt was shown. | Raise the memory-lock limit as for `unlock` (see [`unlock`](#unlock)), restart the service and run `init` again. |

#### Recovery key after a failed `init` or `import`

This is about the new recovery key that the failed run showed.

- **Discard it** if the command ended before you gave `yes` (typed or on stdin), or if the message says that it opens
  nothing.
- **Keep it** if the message says to keep it, as it does whenever `init` fails at step 9 or `import` at step 10, or if
  the command ended after you gave `yes` (typed or on stdin) without saying whether it worked. A vault that this key
  opens may exist.

`yes` counts as given once it is waiting on stdin, such as in a file or a pipe, even if you saw no prompt. If no message
says what to do with the key, and you can't tell whether `yes` was given, keep the key.

To find out whether a key you kept works, run the same command again:

- **It succeeds, with a new recovery key:** discard the kept key. Keep both keys until then, because a run that
  has shown a new key can still be refused. If that run says that its recovery key opens nothing, it means its own new
  key, not the kept one.
- **`busy`:** another command is running, perhaps the first run. Wait a few seconds and try again.
- **`already-initialized`, and the message says that the vault is Initialized:** a vault exists, but your key may not
  open it. While the service is Locked or Ready, run `iron-vault recovery check`, and rely on the key only if it passes.
  `recovery-check-failed` means that the key could not be shown to open this vault. Don't rely on the key then, but keep
  it until another recovery key passes the check, because a damaged file can also cause this answer. After any other
  error the key was not judged, so keep it.
- **`already-initialized`, and the message says Unrecognized:** nothing was changed and the key is not confirmed. Keep
  it.
- **Anything else** tells you nothing about the kept key. Keep it.

Don't use `status` to decide: it also shows `locked` when there is no usable vault.

### `unlock`

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `14` | `unlock-denied` | The vault passphrase was wrong. | Try again. After 5 wrong passphrases the attempt limit applies (`unlock-rate-limited`). |
| `15` | `unlock-failed` | The vault did not open for a reason other than the passphrase, such as a damaged or unreadable file. The service stays Locked. | Read the message and the log's `vault.*` events. If `iron-vault recovery check` passes, the recovery key still opens the vault; a failure does not prove that the key is wrong. |
| `16` | `unlocked-unavailable` | The vault opened, but the config check failed, so the service is Unavailable. The message names the redacted reason. | Run `status`, and read the `config.check-failed` event in the log. For `policy invalid`, approve a good config with `config approve`. |
| `27` | `memory-unprotected` | A protected or container install's memory is not locked against swap, so the vault was not opened. The service stays Locked. `recovery check` refuses with this code too. | Raise the memory-lock limit. On the systemd unit, set `LimitMEMLOCK=infinity` and restart the service. Under Docker Compose, set `ulimits: memlock: -1` and run `docker compose up -d`, which recreates the container; `docker compose restart` doesn't apply the change. Then unlock if the service is still Locked. |
| `34` | `unlock-rate-limited` | Too many wrong vault passphrases, here or in migration authorization. No prompt was sent. The message gives the seconds to wait. | Wait that long. The cooldown starts at 30 seconds and doubles up to 15 minutes. `lock` does not clear it. |

### `unlock --recovery`

The checks before the first prompt are `unlock`'s, except that the attempt limit is the recovery key's own. Every
refusal leaves the vault files as they were, and the service Locked.

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `13` | `wrong-state` | The service is not Locked. | Run `iron-vault lock` first, then `unlock --recovery`. |
| `14` | `unlock-denied` | The key could not be shown to open this vault: it may be the wrong key, but damage to `identity.age` or `manifest.age` can also cause this, and the service can't tell them apart. Or the key opens the vault but is not one of its recovery keys. The message says which. | Look for the right key: `recovery check` tests a key without the attempt limit. Don't rely on a key that failed, but keep it. If no key works, follow [If `unlock --recovery` fails](../cookbook/recovery-key.md#if-unlock---recovery-fails) before you consider `reset`, which discards the vault and can't be undone. After 5 failures in a row the recovery key attempt limit applies, whatever caused them. |
| `15` | `unlock-failed` | The vault is not initialized, a file could not be read or is malformed, the inventory check could not write, or a write step failed. For a file, the message names it, and the key was not judged, so this doesn't count towards the attempt limit. For a write step, the message says which vault passphrase opens the vault now. | Read the message, and the log's `vault.unlock-refused` when the vault is not initialized, `vault.recovery-unlock-refused` for a file or `vault.recovery-unlock-failed` for a write. After a failed write step, run `unlock --recovery` again. For a file, don't edit or delete it: fix a read error such as a permission, or follow [If `unlock --recovery` fails](../cookbook/recovery-key.md#if-unlock---recovery-fails). |
| `16` | `unlocked-unavailable` | The new vault passphrase is in force, but the config check after it left the service Unavailable. | As for `unlock`: run `status`, and read `config.check-failed` in the log. |
| `18` | `passphrase-rejected` | The new vault passphrase is under 12 characters, its two copies differ, or it opens an approver key. The message names the rule. | Run the command again with a passphrase that meets the rule. |
| `27` | `memory-unprotected` | As for `unlock`. | As for `unlock`. |
| `30` | `recovery-key-invalid` | The text is not a recovery key: it does not look like `AGE-SECRET-KEY-1...`. No passphrase was asked for. | Check you pasted the whole key. This does not count as a wrong key. |
| `34` | `unlock-rate-limited` | Too many recovery keys in a row could not be shown to open this vault: wrong keys, or a damaged file, as for error `14`. Wrong vault passphrases do not count here. The message gives the seconds to wait. | Wait that long. The cooldown starts at 30 seconds and doubles up to 15 minutes. Meanwhile `recovery check`, which has no attempt limit, can test your other keys. |
| `38` | `recipient-set-invalid` | The vault already has 64 recipients, so the new vault passphrase cannot be enrolled. | Remove a recipient you no longer need with `recipient remove`. That needs the approval passphrase. |
| `39` | `recipient-inventory-damaged` | The key opens this vault, but the recipient inventory (`recipients.age`) is missing or damaged, or does not describe the `identity.age` on disk, so the other recipients could not be kept. The message names the damage. Nothing was changed, and this doesn't count towards the attempt limit. | Do not delete or rewrite either file. Another recovery key meets the same damage. If you remember the vault passphrase, `iron-vault unlock` doesn't read the inventory, so it still opens the vault. Otherwise follow [If `unlock --recovery` fails](../cookbook/recovery-key.md#if-unlock---recovery-fails), which restores the file from a backup. Only if nothing there gets you in is [`reset`](../cookbook/reset-vault.md) left, and it discards the vault and can't be undone. |

### `config approve`

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `7` | `config-invalid` | The proposed config does not parse, does not validate, or would not activate. Nothing was reserved, and the active config is unchanged. | Fix what the message names and approve again. A common case: a route sends a credential to a host its record does not permit, which only `replace` can change. If two listeners have the same `unix_socket` or `address`, give each [its own](configuration.md#listenersname). |
| `8` | `declined` | You did not type `yes` at the summary. | Nothing was changed. |
| `9` | `approval-denied` | The approval passphrase did not open the approver key, the key it opened is not the vault's pinned approver, or the TPM refused a TPM approver's PIN. Nothing was reserved. | Type the approval passphrase, not the vault passphrase. For a TPM approver, type its TPM approval PIN; each wrong PIN counts against the TPM's lockout, so stop after one miss. |
| `10` | `approval-unavailable` | The service cannot run an approval now, no pinned approver can be asked on this install, the TPM signing helper refused a TPM approver for a reason other than its PIN or a lockout (the message names its status), or a `lock` cancelled the approval at its prompt. No version was reserved. | Read the message; the service may be in a state that cannot approve. Try again once `status` shows Ready, or Unavailable with `policy invalid`. |
| `11` | `approval-failed` | The approval failed after it reserved a version and before it committed. That version number is used up. | Read `config.approval-failed` in the log for the step, fix it and approve again. The next approval gets a higher version. |
| `12` | `committed-not-active` | The approval committed, or may have committed, but it is not active, so the service is Unavailable. | Run `status` and read `config.activation-failed` in the log. For `policy invalid`, approve a corrected config. For `recovery needed`, follow [Service states](states.md#what-each-state-means). After an uncertain commit, that is to restart the service, then unlock it if it is Locked: it recovers the version if it was committed. |

### Credentials: `add`, `replace`, `rm`, `list`

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `20` | `name-taken` | `add`: a credential of that name exists, healthy or damaged. `add` never overwrites. | Use `replace` to change it, or `login` for an OAuth account record that isn't damaged, or choose another name. |
| `21` | `credential-invalid` | `add`, `replace`: the name, an origin or the secret breaks its rule, or the credential is too large to store (over 64 KiB once encrypted), and nothing was written. `add --kind oauth-client`: the provider definition breaks a rule. `rm`: the name breaks its rule. The message names the rule, never what you typed. `replace`: the credential is an OAuth account record that isn't damaged. | Fix the argument. Names are what routes reference; origins are `host` or `host:port`, without a scheme. If the credential is too large, check what the CLI read from stdin (a pipe or a file): each line must hold only its value. For a Basic credential, check both the username and the password, because the limit covers the whole record. For an OAuth account record, use `login` to replace it or `rm` to remove it. |
| `22` | `vault-write-failed` | `add`, `replace`, `rm`, `recipient add`, `recipient remove`: writing the vault failed, or a check before it could not be made, as when `replace` or `rm` cannot read the host's account list. `recipient list`, `recipient add`, `recipient remove`, `forget-machine`: the inventory check could not settle a staged recipient change, or did not finish. When a change may have committed, the message says so. | Run `list`, or `recipient list` after a recipient command or `forget-machine`, to see what the vault now holds, fix the cause (often disk space or permissions) and retry. |
| `23` | `unknown-credential` | `replace`, `rm`: no credential of that name. | Check the name with `list`. |
| `24` | `credential-in-use` | `replace`, `rm`: a route of the active config uses the credential and would not activate after the change, or the credential is the client record of an OAuth account record. For `rm` the message names each route; for `replace`, each route and why; for a client record, the account record. `login`: a route that uses the account record would not activate with the requested origins. | For `rm`, approve a config without those routes first. For `replace`, give origins that still suit the routes. For a client record, remove the account record or sign it in again with another client first. For `login`, ask for origins that still suit the routes. |
| `9` | `approval-denied` | `replace`, `rm`, `recipient remove`: the approval passphrase was wrong, or opened a key that is not the asked approver's. Nothing was written. | Type the approval passphrase. |
| `10` | `approval-unavailable` | `replace`, `rm`, `recipient remove`: owner presence could not be checked, or a `lock` cancelled the change at its passphrase prompt. Nothing was written. | Unlock if needed, and run the command again. |
| `12` | `committed-not-active` | `replace`, `rm`: the change committed, but the config check after it left the service Unavailable. | Run `status` and read the log's `config.check-failed`. |
| `26` | `list-too-large` | `list`: the credential list does not fit one admin message. The message gives the count. | Remove credentials you no longer need. |

### `caller-token`

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `25` | `random-source-failed` | The operating system's random source failed, so no token was made. | This points to a broken host. Check the kernel log; do not work around it. |

### `recovery check`

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `30` | `recovery-key-invalid` | The text is not a recovery key: it does not look like `AGE-SECRET-KEY-1...`. | Check you pasted the whole key from where you stored it. |
| `31` | `recovery-check-failed` | The key could not be shown to open this vault. It may be the wrong key, but a damaged vault file can also cause this. | Look for the right key and check that one. Don't rely on the key that failed, but keep it until another recovery key passes. If none passes, or if someone else may have a key, see [what can go wrong](../cookbook/recovery-key.md#what-can-go-wrong) in the recovery key recipe. |
| `32` | `recovery-check-unavailable` | The vault is not initialized, the system clock is outside the years 1970 to 9999, a file the check reads could not be read or is malformed, or the check did not finish, so the key was not judged. | Read the message, which names the cause and, for a file, the file and error kind. Fix it and run the check again. |

### `recipient list`, `recipient add` and `recipient remove`

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `8` | `declined` | `recipient add --recovery`: you did not type `yes` when asked to confirm you saved the new recovery key. Nothing was changed, and the key shown opens nothing. | Discard the key shown, and run the command again when you are ready to store a new one. |
| `35` | `recipient-invalid` | The key is not an `age1...` X25519 recipient key, or (for `recipient add`) the label breaks its rule. The message names the rule. | Copy the key from `recipient list`, or check the key and the label you typed. |
| `36` | `recipient-enrolled` | `recipient add`: the key is already enrolled. It was refused before any prompt. Nothing was changed. | Run `recipient list` to see the enrolled keys. |
| `37` | `unknown-recipient` | `recipient remove`: no enrolled recipient has this key. Nothing was changed. | Run `recipient list` and copy the key from it. |
| `38` | `recipient-set-invalid` | `recipient add`: the set after the change would break the independence rule or hold more than 64 recipients. `recipient remove`: the vault would be left without its operational recipient or without a recovery recipient, or, in a Protected or Container service, the key is the `host-unlock` recipient whose identity the unlock handoff holds. The message names which part. Nothing was changed. | Read the message. The vault always needs its operational recipient and one recovery recipient. To replace the host unlock identity, enrol the new one with `recipient add --host-unlock` and restart until the stack reaches Ready with no `unlock`, then remove the old one. To retire host unlock, stop and disable the handoff unit and remove its credential first. |
| `39` | `recipient-inventory-damaged` | The recipient inventory (`recipients.age`) is missing or damaged, or does not describe the `identity.age` on disk. The message names the damage. Nothing was changed, and the service stays Ready. | Do not delete or rewrite either file. A vault initialized before recipient commands has no inventory, and the message says so. Keep all your recovery keys. `recovery check` doesn't read the inventory, so you can still try it with each key. A damaged `identity.age` can make the check fail, or stop it judging the key. Don't rely on a key unless it passes, but keep it either way. Even a key that passes can't be used with `unlock --recovery` while this problem remains. |

All three commands also answer `wrong-state` outside Ready, `busy` while another command holds the service-wide lock, and
`vault-write-failed` for the causes its row under
[Credentials](#credentials-add-replace-rm-list) gives for each command.

### `forget-machine`

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `52` | `machine-not-forgotten` | The key is still a recipient of the vault. The message gives its role and says to run `recipient remove` with the same key. The inventory check may first have finished or discarded a staged recipient change; nothing else was changed. | Run the command the message names, then `forget-machine` again. If `recipient remove` refuses because the key is this machine's own host unlock identity, run `forget-machine` on the vault that stays. |

`forget-machine` also answers `recipient-invalid` for a key that is not an `age1...` recipient key, `wrong-state`
outside Ready, `busy` while another command holds the service-wide lock, `recipient-inventory-damaged` and `vault-write-failed` as the
recipient commands do. A warning (a recovery check that is overdue, has never run or is not on record, or a broken
independence rule) is not an error: it goes to stderr and the exit status is `0`.

### `login`

`login` signs a provider account in to an OAuth account record, under a new name or over an account record. Signing
the same account in again through the same client needs no approval passphrase; another account or client, or an
added scope or origin, does. A name that holds any other record, or a damaged one, answers `name-taken`. When a `login`
is refused, no record changes.

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `53` | `not-implemented` | The service knows the command but this build does not carry it out. Nothing was changed. No command answers it in this release. | Check that the CLI and the service are the same release. |
| `54` | `client-invalid` | `--client` breaks the name rule or names no credential, a damaged one, or one that is not an OAuth client record; or the client record could not be read, or was removed or changed during the login, before the code was redeemed or before the account record was written. The message says which. | Check the name with `list`; enrol the client first. If the record changed during the login, run `login` again with a client that `list` shows. If it changed after the code was redeemed, a notice may also tell you to revoke the app's access at the provider. |
| `55` | `address-invalid` | The pasted address does not parse, is not the redirect address the consent URL named, or lacks exactly one `state` and one `code`. | Run `login` again and paste the whole address from the browser's address bar. |
| `56` | `state-mismatch` | The pasted address belongs to another login: its `state` is not the one this exchange made. | Run `login` again, and paste the address from the consent URL this run showed. |
| `57` | `consent-refused` | The pasted address carries an `error`: you or the provider refused consent. The message is fixed: it never repeats what you pasted. | Run `login` again and approve the consent screen. |
| `58` | `provider-request-failed` | The token request or the account request was not sent, failed or was refused, or the token response did not parse, has no refresh token or breaks an account record's rule. The message names the request (token or account) and the HTTP status, error kind or rule, never a response byte. A refusal with `invalid_grant` or `bad_refresh_token` names that code in Iron Vault's own fixed text; any other code is left out. | Check the network and the client record, then run `login` again. A refused code cannot be redeemed twice. |
| `59` | `account-unverified` | The provider did not prove which account signed in: the `id_token` is missing or fails a check, or the account response did not parse or fails one. Or the service could not read the clock to check the `id_token`. The message names the check that failed. | Read the message. Check that the client record's provider definition matches the provider, then run `login` again. |
| `60` | `account-mismatch` | The account the provider verified is not `--account`. | Sign in to the browser as the account you named, or name the account you meant. |
| `61` | `scopes-missing` | The provider granted fewer scopes than you asked for; the message names the missing ones. Google lets you untick scopes. | Run `login` again and leave every requested scope ticked. |
| `62` | `account-taken` | Another account record already holds this account with this client. | Use that record, or remove it with `rm` before signing in under a new name. |

`login` also answers `wrong-state` outside Ready, `busy` while another command holds the service-wide lock,
`name-taken` when the name holds a record that is damaged or not an OAuth account record, `credential-in-use` when a
route that uses the account record would not activate with the requested origins, `credential-invalid` for a name,
scope or origin that breaks its rule or the client's provider definition, `approval-denied`, `approval-unavailable` and
`tpm-locked-out` when owner presence fails, `random-source-failed`, and `vault-write-failed` and
`committed-not-active` as `replace` does.

`login` also answers `vault-write-failed`, and writes nothing, when another command removed or replaced the account
record during the login, or signed an account in under the name while you were at the browser. Run `list` to see what
the name holds now, then run `login` again if you still need it. A token refresh doesn't count as such a change.
`name-taken` also covers a name that was free and was taken during the login by another kind of record, or after the
code was redeemed.

### `approver add` and `approver remove`

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `40` | `approver-invalid` | `approver add`: the label breaks its rule. `approver remove`: the ID is not a version 4 UUID. The message names the rule. Nothing was changed. | Give a label of 1 to 64 bytes with no control characters, or copy the approver ID from `approver list`. |
| `41` | `unknown-approver` | `approver remove`: no pinned approver has this ID. It was refused before any prompt. Nothing was changed. | Run `approver list` and copy the ID from it. |
| `42` | `approver-set-invalid` | `approver add`: 16 approvers are already pinned. `approver remove`: it is the last approver. `export`: no software approver is pinned, and a TPM approver's key cannot move to another machine. Each was refused before any prompt. Nothing was changed or exported. | For `add`, remove an approver you no longer use first. The last approver stays: enroll another one before you remove it. For `export`, enroll a software approver with `approver add` first. |
| `43` | `approver-in-use` | `approver remove`: this approver signed the active approval, and removing it would stop the active config verifying and take every route down. It was refused before any prompt. Nothing was changed. | Approve the config again with another approver (switch to it at the prompt), then remove this one. |
| `44` | `approver-kind-unavailable` | This install does not offer that signer kind, or cannot make that kind of signer now. `software` is always offered; `tpm` only on a protected or Compose install whose TPM signing helper socket exists; `hardware` is not built yet. For `tpm`, the message says why the helper refused or could not be reached, or that it returned an unusable key (a lockout is `tpm-locked-out`, below). Nothing was changed. | Leave out `--kind`, or use `--kind software`. For `tpm`, fix what the message names, such as raising the TPM's dictionary-attack lockout interval to at least 600 seconds. An unusable key is a fault in the helper or the TPM, and trying again may not help: use `--kind software` until it is fixed. |
| `9` | `approval-denied` | The passphrase did not open the asked approver's key. The vault passphrase and a recovery key never authorize an approver change. Any pinned approver may authorize a removal, the one being removed included. Nothing was written. | Type the approval passphrase of the approver the prompt names, or switch to another approver. |
| `10` | `approval-unavailable` | Owner presence could not be checked, or a `lock` cancelled the change at its passphrase prompt. Nothing was written. | Unlock if needed, and run the command again. |
| `18` | `passphrase-rejected` | The new approval passphrase is under 12 characters, the new TPM approval PIN is under 6, or the two copies differ. Nothing was written. | Run the command again and choose a passphrase or PIN that meets the rule, different from the vault passphrase. |
| `22` | `vault-write-failed` | The approval state (`approval.age`) did not read back before any prompt, or the enrollment or removal failed. The message says whether it may have committed. | When the message says nothing was changed, read the log's `approver.change-failed` and fix its cause. When it may have committed, check the approvers before trying again. |

Both also answer `wrong-state` outside Ready (`approver add` also when a `lock` cancels it at the new passphrase
prompt), and `busy` while another command holds the service-wide lock.

### TPM approvers

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `51` | `tpm-locked-out` | `config approve`, `replace`, `rm`, `recipient remove`, `recipient add`, `approver add`, `approver remove`, `login` and `export`: the TPM is in dictionary-attack lockout, or the signing helper is holding back its share of the tries to keep the rest for other users of the TPM. The message gives the whole seconds to wait. Nothing was reserved, signed or changed. | Wait that long, or switch to another approver at the prompt (the software approver is unaffected). The TPM forgets one wrong try per lockout interval. |

### `reset`

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `49` | `nothing-to-reset` | No vault file is there, at the request or after you confirmed. The message says to run `init`, or names the first file that is there and says to move it aside first. Nothing was removed. | Run `iron-vault init`, or move the named file aside. |
| `50` | `reset-failed` | The directories could not be read, the vault ID could not be read and `reset` cannot ask for the path instead, or the state directory's path is not UTF-8, so nothing was removed. Or a check before the first write, syncing the config or state directory before the first write (try again later), writing the reset marker or removing a file failed, and the message says whether the vault is unchanged (no file was removed) or the next `reset` finishes the job. Or the reset ended without a result, and the next `reset` finishes the job. If it stopped before removing anything and writing the owner-lock file failed or could not be confirmed, the message ends by saying that a restart, crash or reboot may open the vault unattended if host unlock is set up. | Fix the cause the message names, then run `iron-vault reset` again. While a reset is unfinished, `status` shows `reset unfinished`. If the message warns about the owner-lock file, don't restart the service, and run `reset` again soon: it writes the file again before it removes anything. |

`reset` also answers `wrong-state` in Starting, Checking and Stopped, and `declined` when what you typed does not
match, or when, with a vault file still there, the vault changed after the summary or a vault ID that could not be
read then is known. When stdin is not a terminal or `/dev/tty`
cannot be opened, the CLI exits with `3` before it connects.

### Migration authorization

`recipient add` and `export` share these codes.

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `28` | `migration-denied` | Migration authorization was refused: the vault passphrase or TPM approval PIN was wrong, the envelopes the passphrase opened are not this vault's, or the authorization expired, was used already or is for another operation. Nothing was exported or rewrapped. | Start the command again with the right vault passphrase or PIN. Each wrong PIN counts against the TPM's lockout. |
| `29` | `migration-unavailable` | Migration authorization could not be checked (for a TPM approver, the message names the signing helper's status), no method could be asked, or a `lock` cancelled the command at its authorization prompt, at `export`'s export passphrase prompts, or when `recipient add --recovery` asked you to confirm you saved the new recovery key. Nothing was exported or rewrapped. | Read the message and try again, or switch to the vault passphrase at the prompt. |
| `33` | `migration-rate-limited` | Too many wrong vault passphrases in a row. The message gives the seconds to wait. | Wait that long. The limit is the one `unlock` shares. |

### Migration bundle

`export` raises `export-failed`; `import` raises the other three. `import` also answers `declined`, `already-initialized`,
`passphrase-rejected`, `memory-unprotected` and `wrong-state` as `init` does, and `busy` while another `init` or `import`
holds the service. `export` also answers `passphrase-rejected` when the export passphrase is
under 12 characters or its two copies differ, and `wrong-state` outside Ready.

| Code | Name | Meaning | What to do |
|---|---|---|---|
| `45` | `export-failed` | `export`: the snapshot checks found damage before any prompt, or the snapshot or the transfer failed after you authorized it: a deadline passed, or a `lock` cancelled it between frames. The message names the step and, for a file, its name and the error kind. No bundle was completed. | Read the message, fix what it names, and run `export` again. |
| `46` | `bundle-invalid` | `import`: the bytes are not a migration bundle this version reads, are larger than the limit, or fail a check with the vault identity. The message names the rule or check, never a byte of the bundle. Nothing was written. | Export the bundle again from the source with a matching version. |
| `47` | `import-denied` | `import`: the export passphrase does not open the bundle's identity envelope. Nothing was written. | Run `import` again with the passphrase chosen at `export`. |
| `48` | `import-failed` | `import`: `--host-unlock` was asked for and the service has no host unlock identity to enrol (a build or profile without host unlock, an absent handoff, or one that is not trusted), raised before any prompt; or the initialization state or the service clock could not be read, the config or state directory could not be synced before any change (try again later), or the check of the bundle did not finish. In each of these cases nothing was written. Or a write failed, or ended without a result. The message names the reason or the step. | For a missing host unlock identity, provision the handoff and run `import` again, or run it without `--host-unlock` and enrol later with `recipient add --host-unlock`. For anything else, if a recovery key was shown, first see [Recovery key after a failed `init` or `import`](#recovery-key-after-a-failed-init-or-import). Then fix the cause the message names and run `import` again. It discards an unfinished vault first, if there is one. If it answers `already-initialized`, nothing was changed. |

## Proxy refusals

A refused request gets one of these statuses. Each status has one short fixed body, whichever check refused the request, so a
caller learns nothing about other callers' routes. The `reason` is in the log's `request.completed` record, never in
the response. A refusal before the route's credential is added sends nothing upstream.

| Status | Body | `reason` values |
|---|---|---|
| `400` | `bad request`, or for a request form the service does not accept, the rule broken (below) | `connect_not_supported`, `not_origin_form`, `upgrade_not_supported`, `unsupported_version`, `bad_target`, `bad_method`, `bad_header`, `ambiguous_framing`, `foreign_marker`, `malformed_marker` |
| `401` | `unauthorized` | `unauthenticated` |
| `403` | `forbidden` | `not_granted`, `method_not_allowed`, `path_not_allowed` |
| `404` | `not found` | `no_route` |
| `408` | empty | `request_timeout` |
| `413` | empty | `request_too_large` |
| `429` | `too many requests`, with `Retry-After` in whole seconds | `rate_limited` |
| `500` | `internal error` | `service_defect` |
| `502` | `bad gateway` | `upstream_connect`, `upstream_tls`, `upstream_protocol`, `upstream_body`, `unsupported_coding`, `redirect_refused` |
| `503` | the unavailable reason (`locked`, `policy invalid`, `checking` or `recovery needed`), or `service unavailable` | `locked`, `policy_invalid`, `checking`, `recovery_needed`, `withdrawn`, `route_unavailable`, `credential_unavailable`, `credential_needs_login`, `token_unavailable`, `credential_unusable` |
| `504` | `gateway timeout` | `upstream_timeout` |

### 400: the request is malformed

| `reason` | Cause | What to do |
|---|---|---|
| `connect_not_supported` | A `CONNECT` request. The body is `CONNECT is not supported`. | Iron Vault is a base-URL proxy, not a forward proxy. Point the application's base URL at the route prefix instead of setting `HTTPS_PROXY`. |
| `not_origin_form` | The request target is not a path such as `/route/...`, for example a full URL. The body is `the request target must be origin-form`. | As above: use the route prefix as the base URL. |
| `upgrade_not_supported` | A protocol upgrade, such as WebSocket. The body is `protocol upgrades are not supported`. | Not supported in v0. |
| `unsupported_version` | Not HTTP/1.0 or HTTP/1.1. The body is `only HTTP/1.0 and HTTP/1.1 are supported`. | Configure the client for HTTP/1.1. |
| `bad_target` | The path or query broke a rule, such as a `..` segment or an encoded separator. | Fix the URL the application builds. |
| `bad_method` | The method is not one a route may allow. | Use a standard method. |
| `bad_header` | A request header could not be read. | Fix the client. |
| `ambiguous_framing` | The request's length is ambiguous, for example both `Content-Length` and `Transfer-Encoding`. | Fix the client. |
| `foreign_marker`, `malformed_marker` | The request holds a credential placeholder that is not this route's, or is malformed. | Check the placeholder the application sends where its API key goes. |

### 401, 403, 404: who may use what

| Status and `reason` | Cause | What to do |
|---|---|---|
| `401` `unauthenticated` | No caller token, a wrong one, or a peer account no caller names. | Send the token in `Proxy-Authorization: Bearer <token>`, or in the listener's `token_header`. After a token rotation, the old one stops working at once. |
| `403` `not_granted` | The caller is known but its `routes` do not include this route. | Grant the route in the caller's table and approve. |
| `403` `method_not_allowed` | The route's `methods` do not allow this method. | Widen `methods`, or call it differently. See [Widen or narrow a route](../cookbook/change-route.md). |
| `403` `path_not_allowed` | The route's `paths` do not match. Patterns match the path after the route prefix, as the provider documents it, without the upstream's base path. | Check `paths` against the path you call after the prefix; leave the upstream's base path out. |
| `404` `no_route` | No route has this prefix. Every caller gets the same answer, so it reveals nothing about other callers' routes. | Check the prefix in the URL. |

An upstream's own `401` is relayed as it came, with `outcome` `success` and no `reason`. On a route that names an OAuth
account, Iron Vault also drops the access token that request carried, so the next request refreshes it once the
provider's minimum retry interval has passed. It never sends the request again.

### 413, 408 and 429: limits

| Status and `reason` | Cause | What to do |
|---|---|---|
| `413` `request_too_large` | The request body is over `max_request_body_bytes`, declared or as it streamed. | Send less, or raise the limit in `[limits]` and approve. |
| `408` `request_timeout` | The service had not answered within `request_timeout_secs`. | Check the upstream's latency, or raise the limit in `[limits]` and approve. |
| `429` `rate_limited` | The route's or caller's token bucket is empty. `Retry-After` says when a request will pass. | Wait, or raise `rate_limit` and approve. |

### 500: a service defect

`service_defect` means a final check that should never fail did. Nothing was sent upstream. It is also logged as
`request.defect` at `ERROR`, with the label of the check. Report it as a bug with that record.

### 502 and 504: the upstream

| Status and `reason` | Cause | What to do |
|---|---|---|
| `502` `upstream_connect` | The service could not connect to the upstream. | Check DNS and the network from the service's host. |
| `502` `upstream_tls` | The upstream's TLS certificate did not verify. | Iron Vault never skips verification. For a private CA, set the route's `ca_file`. |
| `502` `upstream_protocol` | The upstream broke the HTTP protocol. | Check the upstream URL is an HTTPS API. |
| `502` `upstream_body` | The upstream's body stopped before its end. | Usually the upstream's problem; retry. |
| `502` `unsupported_coding` | The response uses a content coding the scrubber cannot decode, so it could not be screened for secrets. | The service decodes `gzip`, `deflate` and `br`. Ask the upstream for one of those, or for none. |
| `502` `redirect_refused` | The upstream redirected outside the route's upstream base path, or sent an ambiguous `Location`. | Expected for a redirect that could land in another route. A redirect to another site is passed through instead. |
| `504` `upstream_timeout` | The upstream sent no response headers within `upstream_timeout_secs`, or before the request deadline. | Check the upstream, or raise the limit in `[limits]` and approve. |

### 503: not available now

When the service is not Ready, every request gets `503` before any caller is identified, and the body is the reason
itself:

| Body | `reason` | Meaning | What to do |
|---|---|---|---|
| `locked` | `locked` | The service is Starting or Locked. | `iron-vault unlock`. |
| `checking` | `checking` | A config check is running: after an unlock, a reload, an approval or a credential change. | Retry in a moment. |
| `policy invalid` | `policy_invalid` | The config or its approval did not verify, for example after a hand edit. | Approve a good config: see [Tamper detection and recovery](../cookbook/tamper-detection.md). |
| `recovery needed` | `recovery_needed` | Shared vault state is damaged, or a committed change is unfinished. | Read `vault.shared-state-damaged` or `config.activation-failed` in the log, and its `remediation`. |

When the service is Ready but this request cannot be served, the body is `service unavailable`:

| `reason` | Meaning | What to do |
|---|---|---|
| `route_unavailable` | The route cannot serve: its pinned CA did not load, or it has no upstream client. | `status` lists route faults; the log has `route.pinned-ca-unavailable`. |
| `credential_unavailable` | The route's credential record is damaged, or the OAuth client record an OAuth account names is missing or damaged. Other routes keep working. | `status` shows a damaged record as damaged; repair it with `replace`, unless it is an OAuth client record. It shows an account with a missing or damaged client record as unusable; enroll a new client record and sign the account in again with it. |
| `credential_needs_login` | The route's OAuth account needs a new login. Other routes keep working. | `status` shows the credential as needing login, with its cause; sign in again. |
| `token_unavailable` | The route's OAuth account has no access token now: the last refresh failed, or an upstream `401` dropped the token, and the next refresh waits for the provider's minimum retry interval. For a GitHub App account, also while an admin command holds the vault and the token has expired, or while a refreshed token waits for its refresh token to be written. | Retry after the provider's minimum retry interval: 60 s for Google, 300 s for a GitHub App. If it persists, `credential.refresh-failed` or `credential.refresh-write-failed` in the log says why. |
| `credential_unusable` | The record loaded but its kind could not produce the request's credential, for example because the route has a header slot and the static key or the OAuth account's access token is not ASCII. A query slot takes such a static key. | For a static key or Basic credential, replace it with one of the right kind; for a static key on a header slot, check the key for a character that isn't ASCII, and replace it with the exact key the provider issued. For an OAuth account, the route works again only if a later refresh, or the first refresh after a new login, gets an ASCII token from the provider; if the provider issues only tokens that aren't ASCII, the route can't use that account. |
| `withdrawn` | The policy changed while the request waited, and its snapshot was withdrawn. | Retry. |

### Failures after the response started

Some failures happen after the status line has gone to the caller. The status in the log is then that head's, the
caller's connection is cut, and the `reason` says why:

| `reason` | Meaning |
|---|---|
| `body_corrupt` | The upstream's compressed body did not decode. |
| `body_truncated` | The upstream's body ended early. |
| `body_size_limit`, `body_ratio_limit` | The decoded body passed the size limit or the decompression ratio limit. |
| `body_encode` | Re-encoding the scrubbed body failed. |
| `upstream_body` | The upstream's body stopped. |
| `deadline` | The request deadline passed while the body streamed. |
| `caller_gone` | The caller closed the connection. |
| `service_closed` | The service closed the connection: a lock, a stop, or a config change that dropped or changed the listener. |

### Refusals with no log record

A few refusals happen before Iron Vault's code sees a request, so they write no `request.completed`: hyper's own `431`
for oversized headers and `414` for an oversized target, a connection closed because `max_connections` are open (a
`WARN` diagnostic record), and a TLS handshake or header read that timed out.
