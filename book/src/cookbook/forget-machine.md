# Retire a machine

Remove a retired machine's recipient key from the vault that stays, then retire its sealed unlock credential and, if
nothing else needs it, its TPM. `forget-machine` only checks and prints the steps; you run them yourself.

Old copies of `identity.age` and backups still open with a removed key: **if the machine was lost, rotate the
provider credentials it could reach** (step 4).

Run every `iron-vault` command through `sudo` (see [`sudo` in a protected
installation](../reference/cli.md#sudo-in-a-protected-installation)).

## Prerequisites

- **The vault that stays**, running and Ready, on another machine. Don't run the commands on the retired machine.
- **The retired machine's recipient key**, the `age1…` text. For a machine with TPM unlock it is the `host-unlock` line of
  `iron-vault recipient list`, or what the provisioning script printed. If the machine's vault was moved with
  `export` and `import`, the new vault never held the old key; use the one the old machine's `recipient list` or
  provisioning output showed.
- **Your approval passphrase**, if the key is still a recipient (step 1).

## Steps

### 1. Remove the recipient, if it is still one

```sh
iron-vault recipient list
iron-vault recipient remove age1…
```

`recipient remove` asks for the approval passphrase; see [manage recipients](recipients.md).

### 2. Check that it is gone

```sh
iron-vault forget-machine age1…
```

If the key is gone, it prints three facts and then the steps for the retired machine:

```text
age1… is not a recipient of this vault. Check that it is the key the retired machine had: this command cannot tell a removed key from one that was never enrolled.
independence rule: holds
recovery last checked: 2026-11-04 (7 days ago)
```

A mistyped key also reads as gone, so compare the key it repeats with the one on the retired machine.

Fix any warning (printed first, on stderr) before you clear any TPM:

- **`the recovery check is overdue`, `has never run` or `is not on record`.** Run [`recovery check`](recovery-key.md) with
  your offline recovery key.
- **`the vault no longer meets the independence rule`.** Add the missing `operational` or `recovery`
  recipient with `recipient add`.

### 3. Follow the steps it prints, on the retired machine

Steps 1 to 3 run as root on the retired machine. In order:

1. **Find out what else uses the TPM.** Clearing it destroys every key it holds. List the TPM keyslots of each LUKS
   device with `systemd-cryptenroll DEVICE`; look for other sealed credentials with
   `grep -rlE 'LoadCredentialEncrypted|SetCredentialEncrypted|ImportCredential' /etc/systemd /run/systemd /usr/lib/systemd`
   and `ls /etc/credstore.encrypted /run/credstore.encrypted /usr/lib/credstore.encrypted /usr/local/lib/credstore.encrypted`;
   list the persistent handles with `tpm2_getcap handles-persistent`. The handle `0x81000001` is systemd's storage root key,
   shared by every `systemd-creds` user on the machine. List the NV indices with `tpm2_getcap handles-nv-index`: clearing
   the TPM destroys them, and other software keeps state there (the systemd-pcrlock policy, which LUKS keyslots enrolled with
   `--tpm2-pcrlock` depend on, and `tpm2-totp`). Also ask the machine's other users, and check for other software that keeps keys in the TPM.
2. **Delete the sealed credential.** `systemctl stop iron-vault-host-unlock.service`, then
   `rm /etc/iron-vault-host/host-unlock.cred`. A copy of that file in a backup still opens on this TPM.
3. **Clear the TPM only if nothing else needs it and the recovery path is verified.** Use the firmware's clear-TPM setting, or `tpm2_clear`. If step 1 found
   another user, leave the TPM alone: step 2 has retired the machine from this vault, and only old backup copies stay
   reachable through this TPM. Do not clear a shared TPM.

If the machine held only an added or recovery key, there is no TPM step: delete that key where it was kept.

The machine may also still hold its own copy of the vault. Retire it with [`iron-vault reset`](reset-vault.md) or by
purging the package, and delete `/etc/iron-vault-host/provisioning.txt` beside the sealed credential.

### 4. If the machine was lost or stolen, rotate

On the vault that stays, for each static key and Basic credential in `iron-vault list`, have the provider reissue it,
then give the name and the origins `list` shows:

```sh
iron-vault replace NAME --origin openexchangerates.org
```

See [rotate a key](rotate-key.md). That `replace` step does not apply to OAuth client records (`oauth_client` in the
list) or OAuth account records (`oauth_refresh`). For those:

1. For each OAuth client, create a new client secret at the provider and disable the old one. Enroll the new secret
   under a new name. `PROVIDER` is a shipped name, such as `google`, or the path of a provider definition file:

   ```sh
   iron-vault add NEW_CLIENT --kind oauth-client --provider PROVIDER
   ```

2. For each OAuth account, revoke the app's access at the provider before signing in again. Then sign in under the same
   name with the new client. Repeat `--origin` for each origin, and add `--scope SCOPE` for each scope the account
   needs, if its provider takes scopes. The change of client needs the approval passphrase:

   ```sh
   iron-vault login NAME --client NEW_CLIENT --origin ORIGIN --account ACCOUNT
   ```

   That login may tell you to revoke the app's access for an account. If you already revoked this app's access for that
   account before signing in, and the provider confirmed it, do not revoke it again: that could end the new sign-in.
   Otherwise, revoke it now, then run the same login again.

See [sign in an OAuth account](oauth.md) for both commands.

## What can go wrong

- **`machine-not-forgotten`.** The key is still a recipient. Run `recipient remove` with the same key. If
  that is refused because the key is the host unlock identity this service holds, you ran the command on the machine being
  retired; run it on the vault that stays.
- **`wrong-state`.** The service is not Ready. Run `iron-vault unlock`.
- **`recipient-invalid`.** The argument is not an `age1…` key.
- **`busy`.** Another operation holds the service-wide lock; try again.
- **`recipient-inventory-damaged`.** The recipient inventory is missing or damaged; nothing was changed. See
  [errors](../reference/errors.md#recipient-list-recipient-add-and-recipient-remove).

## Reference

- [CLI](../reference/cli.md#iron-vault-forget-machine) and [errors](../reference/errors.md#forget-machine).
- [Audit log](../reference/audit-log.md): `recipient.forget-checked`.
- [Forget machine design](../../../design/forget-machine.md): what it checks, and why it runs on the vault that stays.
- Related: [manage recipients](recipients.md), [reset the vault](reset-vault.md), [unlock at boot with a TPM](tpm-unlock.md).
