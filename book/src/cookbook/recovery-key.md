# Check and store your recovery key

*Checked with `iron-vault 0.2.0-alpha (features: dev-mode)`, built from `main` at `378d57d`.*

Store the **recovery key**, the `AGE-SECRET-KEY-1…` line `init` showed you once, and prove it opens your vault. The
service keeps no copy. Check it while the vault passphrase still works, so a bad copy can still be replaced. See the
[recovery design](../../../design/recovery.md) for what the check proves.

## Prerequisites

- The service running, Locked or Ready. The check works in both.
- The recovery key from `init`.

## Steps

### 1. Store the key

Keep it apart from the vault and from the machine:

- **An independent password manager**, one this machine doesn't sync from, or **paper**, kept somewhere safe. `init`
  also shows the key as a QR code, which you can print.
- Optionally, a passphrase-encrypted file of your own as well, such as one made with `age -p`.
- Never beside the vault or in the same backup. An encrypted file must live off this machine too.

Keep a copy of your approved config and the output of `iron-vault list` with it: if the vault is lost, they list the
credentials to reissue.

### 2. Check the key

```sh
iron-vault recovery check
```

It asks for the key with echo off:

```text
Recovery key:
the recovery key opens vault 8c597c79-…: checked 2026-11-07T10:24:07Z
```

Or pipe it in:

```sh
pass show iron-vault-recovery | iron-vault recovery check
```

It changes nothing in the vault, and works while Locked (here after `iron-vault lock`):

```text
locked
the recovery key opens vault 8c597c79-…: checked 2026-11-07T10:24:09Z
```

### 3. See when you last checked

```sh
iron-vault status | grep recovery
```

```text
recovery last checked: 2026-11-07 (today)
```


### 4. Answer the reminders

After 90 days without a check, the service logs a `recovery.reminder` record at INFO (at most once a week), and
`status` adds `, overdue`. The log is the only reminder, so alert on that event; the
[log operations guide](../reference/log-operations.md#querying) has the query. Set the interval, 7 to 365 days, in the
approved config:

```toml
[recovery]
reminder_days = 90
```

Run the check again whenever you move the key to a new place.

### 5. If you forget the vault passphrase

*Not yet run against a build: the output below is what the code prints.*

Lock the service if it is Ready, then unlock with the recovery key instead:

```sh
iron-vault lock
iron-vault unlock --recovery
```

It asks for the key, then for a new vault passphrase twice, all with echo off:

```text
Recovery key:
Choose a new vault passphrase of at least 12 characters, different from every approval passphrase. Once the recovery unlock finishes, unlock refuses the forgotten vault passphrase.
New vault passphrase:
Repeat the new vault passphrase:
the vault is unlocked with the recovery key and has a new vault passphrase: the service is Ready
```

From now on `unlock` takes the new passphrase only. It also counts as a recovery check. After 5 keys in a row that
could not be shown to open the vault, it waits 30 seconds before the next try, doubling up to 15 minutes; wrong vault
passphrases don't count towards that.
A copy of `identity.age` made before still opens with the forgotten passphrase, so if it may have leaked, rotate the
credentials at their providers too.

If it fails, see [If `unlock --recovery` fails](#if-unlock---recovery-fails) before anything else.

## What can go wrong

- **`iron-vault: the service answered error 30 (recovery-key-invalid): the text is not an AGE-SECRET-KEY-1... recovery
  key`.** Not a recovery key: a truncated paste, a missing line, or another kind of key.
- **`iron-vault: the service answered error 31 (recovery-check-failed): the recovery key could not be shown to open
  this vault`.** You may have used the wrong key, so look for the right one and check it. A damaged vault file can
  also make the right key fail, so don't rely on a key that failed, but keep it until another recovery key passes.
    - **If no key passes,** you may have no recovery key to fall back on if you forget the vault passphrase.
      [Add a new recovery key](recipients.md) now and check it. Don't remove the old key's recipient until the new key
      passes. If the service is Ready, don't lock, restart or reload (SIGHUP) it before then: a damaged vault might not
      unlock again.
    - **If you can't add a key, or the new key fails too,** keep all your keys, and don't edit or delete any vault
      files. If the service is still Ready, keep it running if you safely can. See what to do for an error from
      [`recipient add`](../reference/errors.md#recipient-list-recipient-add-and-recipient-remove) or
      [`unlock`](../reference/errors.md#unlock), or if the service is Unavailable with
      [`recovery needed`](../reference/states.md#what-each-state-means). Some damage can't be repaired.
    - **If someone else may have the old key,** [rotate the provider
      credentials](forget-machine.md#4-if-the-machine-was-lost-or-stolen-rotate) now, without waiting for a check:
      removing its recipient doesn't stop it opening older copies of `identity.age`. If a recovery key other than the
      old one passes the check now, keep it and remove the old key's recipient. Make sure you pasted the key you'll
      keep, because the old key can pass too until its recipient is removed. Otherwise add and check a new key first,
      as above. Don't remove a recipient unless you're sure that its `age1…` key is the old key's.
- **`recovery-check-unavailable`.** A vault file could not be read; this says nothing about the key.
  `status` and the log name the file.

Each check logs a `recovery.checked` record with `recovery_outcome` `opened`, `invalid`, `failed` or
`unavailable`.

## If `unlock --recovery` fails

A damaged vault file can stop the right key working. It can cause error 14 (`unlock-denied`) with `the recovery key
could not be shown to open this vault`, error 15 (`unlock-failed`) when the message names a file, and error 39
(`recipient-inventory-damaged`); error 34 can come after five of error 14. None of these proves that the key is wrong.
The [errors reference](../reference/errors.md#unlock---recovery) has each one. **`reset` discards the vault and can't
be undone,** so work through these steps first:

1. **Leave the vault files as they are.** Don't edit, delete or move anything in the
   [state directory](../reference/files.md#the-state-directory). Before you restore a file, copy the whole directory
   with `cp -a` as root, which keeps each file's owner and mode, into a directory only root can enter, such as `/root`
   (in development mode, as yourself, into one only you can enter), so you can put it back. Once the vault works again,
   after a restore or after `reset`, destroy this copy: it still opens with the old recovery key and vault passphrase.
2. **Try every recovery key you have,** including any you added with `recipient add --recovery`. Test each one with
   `iron-vault recovery check`, which works while the service is Locked and has no attempt limit, then run
   `unlock --recovery` with one that passes. Keep every key, even one that failed, but don't rely on one that has never
   passed.
3. **After error 39, another key won't help:** the key opened the vault, and the damage is in `recipients.age`, which
   every recovery unlock needs. If you remember the vault passphrase after all, `iron-vault unlock` still works,
   because it doesn't read that file.
4. **Restore from a backup, if you have one.** Stop the service before you put any file back, and start it again
   before you run `unlock --recovery`: on a protected install as
   [Stop the service](../installation/linux-install.md#stop-the-service) says; with Compose by running
   `sudo docker compose -f /etc/iron-vault-host/compose.yaml stop iron-vault`, then the same with `start`; in
   development mode by stopping `iron-vault serve` and running it again. Put back the file the message names, then run
   `unlock --recovery` again.
   After error 39 that is `recipients.age`, which a backup holds correctly only if no recipient was added or removed
   since; otherwise restore it together with `identity.age` from the same backup. After error 14 no file is named:
   restore the whole state directory from one backup rather than mixing files from different times. Each file you put
   back must have the owner and mode that [files and locations](../reference/files.md#the-state-directory) lists:
   `0600`, owned by the service account (`iron-vault` on a protected install, yourself in development mode). If the
   service account can't read a file, you get error 15. A restored state directory must itself be `0700` and owned by
   the service account, or the service refuses to start. Copying with `cp -a` as root from a backup that kept them
   keeps both. If a restore doesn't help, put back your copy from step 1.

   What you restore is as it was when the backup was made: a credential or approver removed since then works again,
   and one added since then is gone. If you restored `approval.age` (a whole-directory restore does) from before the
   last approval, `unlock --recovery` ends with error 16 and `status` shows `policy invalid`, where the service accepts
   only `config approve`: first approve a config that uses only the credentials and origins the backup has, signed by
   an approver the backup has (one removed since then works again; one added since then doesn't). Once the service is
   Ready, redo every change made since the backup (credentials added, replaced or removed; recipients and approvers
   added or removed, including removing again any approver whose passphrase leaked), then approve the current config
   and follow what `status` says.
5. **Only then, `reset`.** If no key, passphrase or backup gets you in, [reset the vault](reset-vault.md). It deletes
   every credential, the config and its signatures, and can't be undone. Keep your keys and the copy from step 1 until
   the new vault is working.

## Reference

- [CLI](../reference/cli.md#iron-vault-recovery-check): `recovery check`, and [`unlock`](../reference/cli.md#iron-vault-unlock)
  for `--recovery`.
- [Errors](../reference/errors.md#unlock---recovery) of `unlock --recovery`.
- The [recovery unlock design](../../../design/recovery-unlock.md).
- The [recovery design](../../../design/recovery.md): what the check proves, and the reminder schedule.
- [§16](../../../design/iron-vault-specification.md#16-administration-recovery-and-migration) of the
  specification.
