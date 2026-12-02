# Reset the vault

Discard the vault and its config and make a new, empty vault. Use it only when no way in is left: neither the vault
passphrase nor any recovery key opens the vault, or no approver can answer
([why to keep a second approver](approval-signers.md#why-keep-a-second-approver)). If you forgot the vault passphrase
but have the recovery key, run [`iron-vault unlock --recovery`](recovery-key.md#5-if-you-forget-the-vault-passphrase)
instead, which sets a new passphrase and keeps everything. If that fails, a damaged vault file may be the cause rather
than the key: work through [If `unlock --recovery` fails](recovery-key.md#if-unlock---recovery-fails) before you
reset. If the vault passphrase works and an approver answers,
[rotate the recovery key](recipients.md) or [the approval passphrase](approval-signers.md) instead.
After an upgrade that cannot read the vault, see [Recover from an upgrade](breaking-upgrade.md) first.

**`reset` cannot be undone.** Every credential, the config and its signatures are deleted. **It is not secure
erasure:** a backup of the old vault still opens with the old recovery key and vault passphrase, so rotate at the
provider any credential that may have leaked.

The commands are for [development mode](../installation/development-mode.md). In a protected installation, use `sudo`
and read the config from `/etc/iron-vault/config.toml`; see
[`sudo` in a protected installation](../reference/cli.md#sudo-in-a-protected-installation).

## Prerequisites

- The service running, Ready, Locked or Unavailable.
- An administrator account: `reset` is refused to anyone else.
- A terminal. The confirmation must be typed at one; `reset` cannot be scripted or fed from a pipe.

## Steps

### 1. Keep what you will need

Reset keeps no copy of anything. Save:

- **Your own copy of the config.** If you have lost it, copy the published one before you confirm.
- **The output of `iron-vault list`** (needs the vault unlocked), so you know which credentials to reissue.

```sh
cp ~/.config/iron-vault-dev/config.toml ~/iron-vault-config.toml
iron-vault list > ~/iron-vault-credentials.txt
```

Credential values cannot be recovered. Each key is reissued by its provider.

### 2. Reset

```sh
iron-vault reset
```

It shows what it will discard, then asks you to type a confirmation, usually the vault ID:

```text
Type 3f1c9a5e-0b9c-4f7e-8a41-6d2b7e0c1a55 to discard this vault
```

Type or paste what the prompt shows; anything else, or Ctrl-C, removes nothing. It shows the state directory's path
instead of a vault ID when:

- no vault is Initialized, as after a half-finished `init` or `reset`; or
- the vault is not open and the summary says its ID cannot be read: `manifest.age` is damaged, or another release
  wrote it. If that release can still open the vault, go back to it instead of resetting.

When `reset` can read the vault ID, it does not accept the path. The service keeps serving until you confirm, then
stays Locked. On a host unlock installation, that relies on the owner-lock file: if `reset` can't write it and then
stops before removing anything, a restart may open the vault again, and `reset` says so.

On success it prints how many files it removed, and any file it left in place. After a path, the first line says
`discarded the vault files` instead of naming a vault:

```text
reset: discarded vault 3f1c9a5e-0b9c-4f7e-8a41-6d2b7e0c1a55; 7 files removed
next: run `iron-vault init`
```

The audit log, TLS files, the host unlock credential and any file it did not recognise stay. If it names a file it
left in place, move that aside before the next step.

### 3. Create the new vault

```sh
iron-vault init
iron-vault unlock
```

Store the new recovery key as in [check and store your recovery key](recovery-key.md). On a Compose or host-unlock
installation, run `iron-vault init --host-unlock` instead.

### 4. Rebuild

Add each credential again with the value its provider reissued, then approve your copy of the config:

```sh
iron-vault add fx_key --origin openexchangerates.org
iron-vault config approve ~/iron-vault-config.toml
```

Your callers' tokens still match the `token_hash` lines in your copy of the config.

### 5. Check

```sh
iron-vault status
iron-vault list
```

`status` shows `service: ready` and the new vault ID, and `list` shows the credentials you added.

## What can go wrong

- **`reset` exits with code 3.** It found no terminal; it refuses a pipe or file. Run it from an interactive shell.
- **`nothing-to-reset`.** No vault file is there. Run `iron-vault init`, or move the file the message names aside.
- **`declined`.** What you typed did not match, or the vault changed while the summary was on screen. Nothing was removed;
  run `reset` again.
- **`reset-failed`.** A file could not be read or removed, or a directory could not be synced. Fix the cause the
  message names, or for a sync wait a while, and run `iron-vault reset` again. If `status` shows `reset unfinished`, some files may already be gone, and `unlock` and `init` refuse until
  `reset` finishes.
- **`reset-failed` that says `writing the owner-lock file failed or could not be confirmed`.** The vault may still be
  whole, and if host unlock is set up, a restart, crash or reboot may open the vault unattended. Don't restart the service. Find
  `owner-lock file write failed` in its log, fix the cause, and run `iron-vault reset` again: it writes the file again
  before it removes anything. Don't run `unlock` to retry the write, as the [lock recipe](lock-unlock-restart.md) does
  for `lock`: that opens the vault you mean to discard.
- **`reset-failed`: `cannot read the vault ID from the manifest`.** Nothing was removed. For a permission or storage
  error, fix it and run `reset` again. If `manifest.age` is not a regular file, look at what is there and move it
  aside first. If the service is Ready and the file is damaged, run `iron-vault lock`, then `reset`, which asks for
  the path.

## Reference

- [CLI](../reference/cli.md#iron-vault-reset) and [errors](../reference/errors.md#reset).
- [Audit log](../reference/audit-log.md): `vault.reset-confirmed`, `vault.reset` and `vault.reset-failed`.
- [Reset design](../../../design/reset.md): what is removed, in what order, and why.
- Related: [start over in development mode](start-over.md), [retire a machine](forget-machine.md).
